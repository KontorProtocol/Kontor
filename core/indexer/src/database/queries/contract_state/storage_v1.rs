use std::mem::take;
use std::sync::{Arc, LazyLock};

use libsql::{Connection, Error as DriverError, Row, Rows, Statement, Value, params};

#[cfg(test)]
use super::traversal_probe;
use super::{
    BudgetedStorageValue, Error, LiveProjection, POINT_METADATA, SELECTED_VALUE, Scan,
    StatementSlot, StorageValueReader, live_paths_scan, live_scan_sql, scan_params,
};
use crate::protocol::storage_keys::{KeyCallbacks, KeyRange};
use crate::protocol::storage_point::PointCallbacks;
use crate::protocol::storage_rows::{CursorOwner, RowCallbacks};

struct PointReader {
    metadata: StatementSlot,
    values: StatementSlot,
}

struct PointOwner {
    contract_id: u64,
    reader: Arc<PointReader>,
    path_len: usize,
    statement: Statement,
    rows: Rows,
    row: Row,
}

fn point_owner(value: CursorOwner) -> Result<Box<PointOwner>, String> {
    value
        .downcast()
        .map_err(|_| "StorageV1 received a point read owned by another adapter".to_owned())
}

pub(crate) fn point_callbacks(conn: &Connection) -> PointCallbacks {
    let reader = Arc::new(PointReader {
        metadata: StatementSlot::new(conn, POINT_METADATA),
        values: StatementSlot::new(conn, SELECTED_VALUE),
    });
    (
        Arc::new(move |contract_id, path| {
            let reader = reader.clone();
            Box::pin(async move {
                let path_len = path.len();
                let statement = reader.metadata.checkout().await.map_err(driver_error)?;
                let mut rows = statement
                    .query(params![contract_id, path])
                    .await
                    .map_err(driver_error)?;
                let Some(row) = rows.next().await.map_err(driver_error)? else {
                    drop(rows);
                    reader.metadata.recycle(statement, path_len);
                    return Ok(None);
                };
                let height = row.get(0).map_err(driver_error)?;
                let owner = PointOwner {
                    contract_id,
                    reader,
                    path_len,
                    statement,
                    rows,
                    row,
                };
                Ok(Some((Box::new(owner) as CursorOwner, height)))
            })
        }),
        Arc::new(|owner| {
            Box::pin(async move {
                let owner = point_owner(owner)?;
                let size = owner.row.get(1).map_err(driver_error)?;
                Ok((owner as CursorOwner, size))
            })
        }),
        Arc::new(|owner, height, path| {
            Box::pin(async move {
                let owner = point_owner(owner)?;
                let value = BudgetedStorageValue {
                    contract_id: owner.contract_id,
                    height,
                    path,
                };
                let path_len = value.path.len();
                let mut statement = owner.reader.values.checkout().await.map_err(driver_error)?;
                let bytes = value
                    .read(&mut statement)
                    .await
                    .map_err(|error| error.to_string())?;
                owner.reader.values.recycle(statement, path_len);
                // Keep the metadata snapshot pinned until the selected value has been copied.
                drop(owner.row);
                drop(owner.rows);
                owner
                    .reader
                    .metadata
                    .recycle(owner.statement, owner.path_len);
                Ok(bytes)
            })
        }),
    )
}

static FORWARD_KEYS: LazyLock<String> =
    LazyLock::new(|| live_scan_sql(LiveProjection::Keys, ">", true, Some("cs.path"), None));

struct KeyOwner {
    conn: Connection,
    contract_id: u64,
    descending: bool,
    range: KeyRange,
    scan: Scan,
}

impl KeyOwner {
    async fn start(&mut self) -> libsql::Result<()> {
        let (lo, inclusive, hi) = &self.range;
        let params = scan_params(self.contract_id, lo.clone(), hi.clone());
        if self.scan.slot.is_some() {
            return self.scan.start(params).await;
        }

        let statement = match self.scan.statement.take() {
            Some(statement) => {
                statement.reset();
                statement
            }
            None => {
                let sql = live_scan_sql(
                    LiveProjection::Keys,
                    if *inclusive { ">=" } else { ">" },
                    hi.is_some(),
                    Some(if self.descending {
                        "cs.path DESC"
                    } else {
                        "cs.path"
                    }),
                    None,
                );
                self.conn.prepare(&sql).await?
            }
        };
        self.scan.rows = Some(statement.query(params).await?);
        self.scan.statement = Some(statement);
        Ok(())
    }
}

fn key_owner(value: CursorOwner) -> Result<Box<KeyOwner>, String> {
    value
        .downcast()
        .map_err(|_| "StorageV1 received a key cursor owned by another adapter".to_owned())
}

pub(crate) fn key_callbacks(conn: &Connection) -> KeyCallbacks {
    let forward = Arc::new(StatementSlot::new(conn, &FORWARD_KEYS));
    let conn = conn.clone();
    (
        Arc::new(move |contract_id, range, descending| {
            let scan = match (&range, descending) {
                ((lo, false, Some(hi)), false) => Scan::pooled(forward.clone(), lo, hi),
                _ => Scan::default(),
            };
            Box::new(KeyOwner {
                conn: conn.clone(),
                contract_id,
                descending,
                range,
                scan,
            })
        }),
        Arc::new(|owner| {
            Box::pin(async move {
                let mut owner = key_owner(owner)?;
                if owner.scan.rows.is_none() {
                    owner.start().await.map_err(driver_error)?;
                }
                let Some(full) = owner
                    .scan
                    .next(|row| row.get(0))
                    .await
                    .map_err(driver_error)?
                else {
                    return Ok(None);
                };
                #[cfg(test)]
                traversal_probe::record();
                Ok(Some((owner as CursorOwner, full)))
            })
        }),
        Arc::new(|owner, range| {
            let mut owner = key_owner(owner)?;
            // The first forward skip changes the SQL comparison; later seeks
            // retain and reset the prepared statement, including reverse scans.
            if owner.scan.slot.is_some()
                || owner.range.1 != range.1
                || owner.range.2.is_some() != range.2.is_some()
            {
                owner.scan = Scan::default();
            } else {
                owner.scan.rows = None;
            }
            owner.range = range;
            Ok(owner as CursorOwner)
        }),
    )
}

struct RowOwner {
    contract_id: u64,
    values: StorageValueReader,
    sql: String,
    params: Vec<(String, Value)>,
    rows: Option<Rows>,
    row: Option<Row>,
}

fn owner(value: CursorOwner) -> Result<Box<RowOwner>, String> {
    value
        .downcast()
        .map_err(|_| "StorageV1 received a cursor owned by another adapter".to_owned())
}

fn current(owner: &RowOwner) -> Result<&Row, String> {
    owner
        .row
        .as_ref()
        .ok_or_else(|| "StorageV1 cursor has no current row".to_owned())
}

fn driver_error(error: DriverError) -> String {
    Error::from(error).to_string()
}

pub(crate) fn row_callbacks(conn: &Connection) -> RowCallbacks {
    let conn = conn.clone();
    (
        Arc::new(
            move |(contract_id, lo, inclusive, hi, descending, prefix_len)| {
                let (sql, mut params) = live_paths_scan(
                    LiveProjection::Values,
                    if inclusive { ">=" } else { ">" },
                    contract_id,
                    lo,
                    hi,
                    Some(if descending {
                        "cs.path DESC"
                    } else {
                        "cs.path"
                    }),
                    None,
                );
                params.push((":prefix_len".into(), Value::Integer(prefix_len as i64)));
                Box::new(RowOwner {
                    contract_id,
                    values: StorageValueReader::new(&conn),
                    sql,
                    params,
                    rows: None,
                    row: None,
                })
            },
        ),
        Arc::new(|value| {
            Box::pin(async move {
                let mut owner = owner(value)?;
                if owner.rows.is_none() {
                    let params = take(&mut owner.params);
                    owner.rows = Some(
                        owner
                            .values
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
                let key_bytes = row.get(0).map_err(driver_error)?;
                owner.row = Some(row);
                Ok(Some((owner as CursorOwner, key_bytes)))
            })
        }),
        Arc::new(|value| {
            Box::pin(async move {
                let owner = owner(value)?;
                let size = current(&owner)?.get(1).map_err(driver_error)?;
                Ok((owner as CursorOwner, size))
            })
        }),
        Arc::new(|value| {
            Box::pin(async move {
                let owner = owner(value)?;
                let key = current(&owner)?.get(2).map_err(driver_error)?;
                Ok((owner as CursorOwner, key))
            })
        }),
        Arc::new(|value| {
            Box::pin(async move {
                let owner = owner(value)?;
                let height = current(&owner)?.get(3).map_err(driver_error)?;
                Ok((owner as CursorOwner, height))
            })
        }),
        Arc::new(|value, height, path| {
            Box::pin(async move {
                let mut owner = owner(value)?;
                let value = BudgetedStorageValue {
                    contract_id: owner.contract_id,
                    height,
                    path,
                };
                let bytes = owner
                    .values
                    .read(value)
                    .await
                    .map_err(|error| error.to_string())?;
                owner.row = None;
                Ok((owner as CursorOwner, bytes))
            })
        }),
    )
}
