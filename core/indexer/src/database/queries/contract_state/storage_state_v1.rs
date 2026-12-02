use std::mem::take;
use std::sync::{Arc, Mutex, PoisonError};

use libsql::params::IntoParams;
use libsql::{Connection, Error as DriverError, Rows, Statement, Value, params};

#[cfg(test)]
use super::traversal_probe;
use super::{Error, LiveProjection, live_paths_scan};
use crate::protocol::storage_rows::CursorOwner;
use crate::protocol::storage_state::{StateCallbacks, StateWrite};

const INSERT_STATE: &str = "INSERT OR REPLACE INTO contract_state (contract_id, height, tx_id, size, path, value, deleted, depositor, deposited_gas) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
// SQLite retains bound blobs after reset. One page covers small keys and records.
const MAX_CACHED_BINDING_BYTES: usize = 4096;

struct StateWriter {
    conn: Connection,
    idle: Mutex<Option<Statement>>,
}

impl StateWriter {
    async fn write(&self, row: StateWrite) -> libsql::Result<u64> {
        let ((contract, height, tx), size, path, value, deleted, depositor, gas) = row;
        let cacheable = path.len().saturating_add(value.len()) <= MAX_CACHED_BINDING_BYTES;
        let params = params![
            contract,
            height,
            tx.map(Value::try_from).transpose()?,
            size,
            path,
            value,
            deleted,
            depositor.map(Value::try_from).transpose()?,
            gas.map(Value::try_from).transpose()?,
        ]
        .into_params()?;
        if !cacheable {
            return self.conn.execute(INSERT_STATE, params).await;
        }

        // Take exclusive ownership before awaiting. On error or cancellation the
        // handle is dropped, and a concurrent caller can prepare its own.
        let cached = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let statement = match cached {
            Some(statement) => statement,
            None => self.conn.prepare(INSERT_STATE).await?,
        };
        let changes = statement.execute(params).await?;
        statement.reset();
        self.idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(statement);
        Ok(changes as u64)
    }
}

struct SubtreeOwner {
    conn: Connection,
    sql: String,
    params: Vec<(String, Value)>,
    rows: Option<Rows>,
}

fn driver_error(error: DriverError) -> String {
    Error::from(error).to_string()
}

pub(crate) fn state_callbacks(conn: &Connection) -> StateCallbacks {
    let writer = Arc::new(StateWriter {
        conn: conn.clone(),
        idle: Mutex::default(),
    });
    let scan_conn = conn.clone();
    let exists_conn = conn.clone();
    (
        Arc::new(move |row| {
            let writer = writer.clone();
            Box::pin(async move { writer.write(row).await.map_err(driver_error) })
        }),
        Arc::new(move |contract_id, lower, upper| {
            let (sql, params) = live_paths_scan(
                LiveProjection::Deposits,
                ">=",
                contract_id,
                lower,
                Some(upper),
                Some("cs.path"),
                None,
            );
            Box::new(SubtreeOwner {
                conn: scan_conn.clone(),
                sql,
                params,
                rows: None,
            })
        }),
        Arc::new(|owner| {
            Box::pin(async move {
                let mut owner = owner.downcast::<SubtreeOwner>().map_err(|_| {
                    "StorageV1 received a subtree owned by another adapter".to_owned()
                })?;
                if owner.rows.is_none() {
                    let params = take(&mut owner.params);
                    owner.rows = Some(
                        owner
                            .conn
                            .query(&owner.sql, params)
                            .await
                            .map_err(driver_error)?,
                    );
                }
                let Some(row) = owner
                    .rows
                    .as_mut()
                    .unwrap()
                    .next()
                    .await
                    .map_err(driver_error)?
                else {
                    return Ok(None);
                };
                #[cfg(test)]
                traversal_probe::record();
                let metadata = (
                    row.get(0).map_err(driver_error)?,
                    row.get(1).map_err(driver_error)?,
                    row.get(2).map_err(driver_error)?,
                    row.get(3).map_err(driver_error)?,
                );
                Ok(Some((owner as CursorOwner, metadata)))
            })
        }),
        Arc::new(move |contract_id, lower, upper| {
            let conn = exists_conn.clone();
            Box::pin(async move {
                let (sql, params) = live_paths_scan(
                    LiveProjection::Exists,
                    ">=",
                    contract_id,
                    lower,
                    Some(upper),
                    None,
                    Some(1),
                );
                let mut rows = conn.query(&sql, params).await.map_err(driver_error)?;
                Ok(rows.next().await.map_err(driver_error)?.is_some())
            })
        }),
    )
}

#[cfg(test)]
mod tests;
