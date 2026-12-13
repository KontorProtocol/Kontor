use std::mem::take;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use libsql::params::IntoParams;
use libsql::{Connection, Error as DriverError, Statement, Value, params};

#[cfg(test)]
use super::traversal_probe;
use super::{
    Error, LiveProjection, MAX_CACHED_BINDING_BYTES, Scan, StatementSlot, live_scan_sql,
    scan_params,
};
use crate::protocol::storage_rows::CursorOwner;
use crate::protocol::storage_state::{StateCallbacks, StateWrite};

const INSERT_STATE: &str = "INSERT OR REPLACE INTO contract_state (contract_id, height, tx_id, size, path, value, deleted, depositor, deposited_gas) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";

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

static SUBTREE: LazyLock<String> =
    LazyLock::new(|| live_scan_sql(LiveProjection::Deposits, ">=", true, Some("cs.path"), None));
static EXISTS: LazyLock<String> =
    LazyLock::new(|| live_scan_sql(LiveProjection::Exists, ">=", true, None, Some(1)));

struct SubtreeOwner {
    scan: Scan,
    params: Vec<(String, Value)>,
}

fn driver_error(error: DriverError) -> String {
    Error::from(error).to_string()
}

pub(crate) fn state_callbacks(conn: &Connection) -> StateCallbacks {
    let writer = Arc::new(StateWriter {
        conn: conn.clone(),
        idle: Mutex::default(),
    });
    let subtree = Arc::new(StatementSlot::new(conn, &SUBTREE));
    let exists = Arc::new(StatementSlot::new(conn, &EXISTS));
    (
        Arc::new(move |row| {
            let writer = writer.clone();
            Box::pin(async move { writer.write(row).await.map_err(driver_error) })
        }),
        Arc::new(move |contract_id, lower, upper| {
            Box::new(SubtreeOwner {
                scan: Scan::pooled(subtree.clone(), &lower, &upper),
                params: scan_params(contract_id, lower, Some(upper)),
            })
        }),
        Arc::new(|owner| {
            Box::pin(async move {
                let mut owner = owner.downcast::<SubtreeOwner>().map_err(|_| {
                    "StorageV1 received a subtree owned by another adapter".to_owned()
                })?;
                if owner.scan.rows.is_none() {
                    owner
                        .scan
                        .start(take(&mut owner.params))
                        .await
                        .map_err(driver_error)?;
                }
                let Some(metadata) = owner
                    .scan
                    .next(|row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
                    .await
                    .map_err(driver_error)?
                else {
                    return Ok(None);
                };
                #[cfg(test)]
                traversal_probe::record();
                Ok(Some((owner as CursorOwner, metadata)))
            })
        }),
        Arc::new(move |contract_id, lower, upper| {
            let exists = exists.clone();
            Box::pin(async move {
                let bound_bytes = lower.len().saturating_add(upper.len());
                let params = scan_params(contract_id, lower, Some(upper));
                Ok(exists
                    .first(params, bound_bytes, |_| Ok(()))
                    .await
                    .map_err(driver_error)?
                    .is_some())
            })
        }),
    )
}

#[cfg(test)]
mod tests;
