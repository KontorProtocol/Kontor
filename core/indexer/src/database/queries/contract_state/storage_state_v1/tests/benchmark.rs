use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use anyhow::Result;
use libsql::Connection;

use super::state_callbacks;
use crate::database::queries::{get_checkpoint_latest, insert_contract_state};
use crate::database::types::ContractStateRow;
use crate::protocol::storage_state::WriteState;
use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::token::api as token;
use crate::runtime::wit::Signer;
use crate::runtime::wit::kontor::built_in::context::HolderRef;
use crate::runtime::{ContractAddress, Decimal, TransactionContext};
use crate::test_utils::test_runtime;

fn uncached(conn: Connection) -> WriteState {
    Arc::new(
        move |(
            (contract_id, height, tx_id),
            size,
            path,
            value,
            deleted,
            depositor,
            deposited_gas,
        )| {
            let conn = conn.clone();
            Box::pin(async move {
                assert_eq!(size, value.len() as u64);
                insert_contract_state(
                    &conn,
                    ContractStateRow {
                        contract_id,
                        height,
                        tx_id,
                        path,
                        value,
                        deleted,
                        depositor,
                        deposited_gas,
                    },
                )
                .await
                .map_err(|e| e.to_string())
            })
        },
    )
}

#[tokio::test]
#[ignore = "paired release timing on an idle machine"]
async fn contract_state_write_timings() -> Result<()> {
    let (mut rt, _dir, _name) = test_runtime().await?;
    rt.set_context(1, Some(TransactionContext::builder().build()), None, None)
        .await;
    let addr = ContractAddress {
        name: "workload_storage".into(),
        height: 1,
        tx_index: 0,
    };
    rt.storage
        .insert_contract(
            &addr.name,
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-contracts/binaries/workload_storage.wasm.br"
            )),
        )
        .await?;
    let user = Signer::Id(rt.get_or_create_identity(&random_x_only_pubkey()).await?);
    let core = Signer::Core(Box::new(Signer::Nobody));
    token::issue_to(
        &mut rt,
        &core,
        HolderRef::from(&user),
        Decimal::from("1000000"),
    )
    .await??;
    rt.execute_api(Some(&user), &addr, "init()").await?;
    let conn = rt.storage.conn.clone();
    let initial_hash = get_checkpoint_latest(&conn).await?.unwrap().hash;

    for count in [1, 64] {
        let mut reference = None;
        for round in 0..6 {
            for reuse in [round % 2 == 1, round % 2 == 0] {
                rt.storage.savepoint().await?;
                let write = if reuse {
                    state_callbacks(&conn).0
                } else {
                    uncached(conn.clone())
                };
                let writes = Arc::new(AtomicUsize::new(0));
                let calls = writes.clone();
                rt.storage.host.state.0 = Arc::new(move |row| {
                    calls.fetch_add(1, Ordering::Relaxed);
                    write(row)
                });
                let usage = rt.start_usage();
                let started = Instant::now();
                rt.execute_api(Some(&user), &addr, &format!("seed-entries(0, {count})"))
                    .await?;
                if count > 1 {
                    // Overwrite paid rows, then exercise multi-leaf sets and tombstones.
                    rt.execute_api(Some(&user), &addr, &format!("seed-entries(0, {count})"))
                        .await?;
                    rt.execute_api(
                        Some(&user),
                        &addr,
                        r#"put-sample(false, 1, ["1", "2", "3", "4"])"#,
                    )
                    .await?;
                    rt.execute_api(Some(&user), &addr, "remove-sample(false, 1)")
                        .await?;
                }
                let elapsed = started.elapsed();
                let usage = rt.finish_usage(usage)?;
                let writes = writes.load(Ordering::Relaxed);
                assert!(writes > 0);
                let result = (
                    get_checkpoint_latest(&conn).await?.unwrap().hash,
                    usage,
                    writes,
                );
                assert_eq!(reference.get_or_insert_with(|| result.clone()), &result);
                println!(
                    "count={count} round={round} reuse={reuse} writes={writes} us={}",
                    elapsed.as_micros()
                );
                rt.storage.rollback().await?;
                assert_eq!(
                    get_checkpoint_latest(&conn).await?.unwrap().hash,
                    initial_hash
                );
            }
        }
    }
    Ok(())
}
