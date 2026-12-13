use std::sync::Arc;

use libsql::{Connection, Value, named_params};

use super::{
    Error, LIVE_DEPOSIT, PreparedRead, footprint_cache_add, footprint_cache_set,
    footprint_rebuild_all, live_deposit_gas_sum, read_deposit,
};
use crate::database::queries::{FOOTPRINT_BUILT_KEY, get_meta_u64, set_meta_u64};
use crate::protocol::storage_footprint::FootprintCallbacks;

pub(crate) fn footprint_callbacks(conn: &Connection) -> FootprintCallbacks {
    (
        {
            let conn = conn.clone();
            Arc::new(move |depositor| {
                let conn = conn.clone();
                Box::pin(async move {
                    let result: Result<_, Error> = async {
                        let mut rows = conn
                            .query(
                                "SELECT total_gas FROM depositor_footprint WHERE depositor = ?",
                                [depositor],
                            )
                            .await?;
                        match rows.next().await? {
                            Some(row) => Ok(Some(row.get::<i64>(0)?)),
                            None => Ok(None),
                        }
                    }
                    .await;
                    result.map_err(|error| error.to_string())
                })
            })
        },
        {
            let deposit = Arc::new(PreparedRead::new(conn, LIVE_DEPOSIT));
            Arc::new(move |contract_id, path| {
                let deposit = deposit.clone();
                Box::pin(async move {
                    let result: Result<_, Error> = async {
                        let path_len = path.len();
                        let statement = deposit.checkout().await?;
                        let rows = statement
                            .query(named_params! { ":c": contract_id, ":p": Value::Blob(path) })
                            .await?;
                        let row = read_deposit(rows).await?;
                        deposit.recycle(statement, path_len);
                        Ok(row.map(|row| (row.depositor, row.deposited_gas)))
                    }
                    .await;
                    result.map_err(|error| error.to_string())
                })
            })
        },
        {
            let conn = conn.clone();
            Arc::new(move |depositor, delta| {
                let conn = conn.clone();
                Box::pin(async move {
                    let result: Result<_, Error> =
                        footprint_cache_add(&conn, depositor, delta).await;
                    result.map_err(|error| error.to_string())
                })
            })
        },
        {
            let conn = conn.clone();
            Arc::new(move |depositor| {
                let conn = conn.clone();
                Box::pin(async move {
                    let result: Result<_, Error> = live_deposit_gas_sum(&conn, depositor).await;
                    result.map_err(|error| error.to_string())
                })
            })
        },
        {
            let conn = conn.clone();
            Arc::new(move |depositor, total| {
                let conn = conn.clone();
                Box::pin(async move {
                    let result: Result<_, Error> =
                        footprint_cache_set(&conn, depositor, total).await;
                    result.map_err(|error| error.to_string())
                })
            })
        },
        {
            let conn = conn.clone();
            Arc::new(move || {
                let conn = conn.clone();
                Box::pin(async move {
                    let result: Result<_, Error> =
                        get_meta_u64(&conn, FOOTPRINT_BUILT_KEY, 0).await;
                    result.map_err(|error| error.to_string())
                })
            })
        },
        {
            let conn = conn.clone();
            Arc::new(move || {
                let conn = conn.clone();
                Box::pin(async move {
                    let result: Result<_, Error> = footprint_rebuild_all(&conn).await;
                    result.map_err(|error| error.to_string())
                })
            })
        },
        {
            let conn = conn.clone();
            Arc::new(move || {
                let conn = conn.clone();
                Box::pin(async move {
                    let result: Result<_, Error> =
                        set_meta_u64(&conn, FOOTPRINT_BUILT_KEY, 1).await;
                    result.map_err(|error| error.to_string())
                })
            })
        },
    )
}
