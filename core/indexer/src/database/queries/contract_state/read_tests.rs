use std::cell::Cell;
use std::sync::Arc;

use anyhow::Result;
use indexer_types::BlockRow;
use libsql::Value;

use super::{
    MAX_CACHED_BINDING_BYTES, POINT_METADATA, Scan, StatementSlot, footprint_callbacks,
    key_callbacks, point_callbacks, state_callbacks,
};
use crate::database::queries::{insert_block, latest_live_deposit};
use crate::database::storage_contracts_v1::contract_callbacks;
use crate::protocol::v1::storage_error::ReadError;
use crate::protocol::v1::storage_point::read_value;
use crate::test_utils::{new_mock_block_hash, new_test_db};

#[tokio::test]
async fn overlapping_points_keep_their_snapshot_and_release_it_when_idle() -> Result<()> {
    let (reader, db, _temp) = new_test_db().await?;
    let conn = db.connection();
    insert_block(
        &conn,
        BlockRow::builder()
            .height(1)
            .hash(new_mock_block_hash(1))
            .build(),
    )
    .await?;
    let write = state_callbacks(&conn).0;
    conn.execute("INSERT INTO signers (id, height) VALUES (71, 1)", ())
        .await?;
    let view = reader.connection().await?;
    let points = point_callbacks(&view);
    let deposit = footprint_callbacks(&view).1;
    let path = vec![0];
    assert_eq!(read_value(points.clone(), 4, 1, &path).await?, None);
    write(((1, 1, None), 1, path.clone(), vec![1], false, None, None))
        .await
        .unwrap();
    write(((2, 1, None), 2, path.clone(), vec![2; 2], false, None, None))
        .await
        .unwrap();

    let (first, height) = points.0(1, path.clone()).await.unwrap().unwrap();
    assert_eq!(
        read_value(points.clone(), 2, 2, &path).await?,
        Some(vec![2; 2])
    );
    write((
        (1, 1, None),
        3,
        path.clone(),
        vec![3; 3],
        false,
        Some(71),
        Some(4),
    ))
    .await
    .unwrap();
    let (first, size) = points.1(first).await.unwrap();
    assert_eq!(size, 1);
    assert_eq!(
        points.2(first, height, path.clone()).await.unwrap(),
        vec![1]
    );
    assert!(matches!(
        read_value(points.clone(), 2, 1, &path).await,
        Err(ReadError::ValueTooLarge)
    ));
    drop(points.0(2, path.clone()).await.unwrap().unwrap());
    let (owner, _) = points.0(1, path.clone()).await.unwrap().unwrap();
    assert!(points.2(owner, 99, path.clone()).await.is_err());
    assert_eq!(
        read_value(points.clone(), 3, 1, &path).await?,
        Some(vec![3; 3])
    );
    let expected = latest_live_deposit(&conn, 1, &path).await?.unwrap();
    assert_eq!(
        deposit(1, path.clone()).await.unwrap(),
        Some((expected.depositor, expected.deposited_gas))
    );

    // An idle cursor on the pooled connection would still pin the WAL here.
    let mut checkpoint = conn.query("PRAGMA wal_checkpoint(TRUNCATE)", ()).await?;
    assert_eq!(checkpoint.next().await?.unwrap().get::<u64>(0)?, 0);
    Ok(())
}

#[tokio::test]
async fn reused_reads_follow_paid_overwrites_tombstones_and_rollback() -> Result<()> {
    let (_reader, db, _temp) = new_test_db().await?;
    let conn = db.connection();
    insert_block(
        &conn,
        BlockRow::builder()
            .height(1)
            .hash(new_mock_block_hash(1))
            .build(),
    )
    .await?;
    let write = state_callbacks(&conn).0;
    let points = point_callbacks(&conn);
    let deposit = footprint_callbacks(&conn).1;
    let path = vec![7];
    let key = (1, 1, None);
    conn.execute(
        "INSERT INTO signers (id, height) VALUES (71, 1), (72, 1)",
        (),
    )
    .await?;
    assert_eq!(deposit(1, path.clone()).await.unwrap(), None);
    write((key, 1, path.clone(), vec![1], false, Some(71), Some(10)))
        .await
        .unwrap();
    assert_eq!(deposit(1, path.clone()).await.unwrap(), Some((71, 10)));
    conn.execute("SAVEPOINT change", ()).await?;
    write((key, 1, path.clone(), vec![2], false, Some(72), Some(20)))
        .await
        .unwrap();
    assert_eq!(deposit(1, path.clone()).await.unwrap(), Some((72, 20)));
    assert_eq!(
        read_value(points.clone(), 1, 1, &path).await?,
        Some(vec![2])
    );
    write((key, 0, path.clone(), vec![], true, None, None))
        .await
        .unwrap();
    assert_eq!(deposit(1, path.clone()).await.unwrap(), None);
    assert_eq!(read_value(points.clone(), 1, 1, &path).await?, None);
    conn.execute_batch("ROLLBACK TO change; RELEASE change")
        .await?;
    assert_eq!(deposit(1, path.clone()).await.unwrap(), Some((71, 10)));
    assert_eq!(read_value(points, 1, 1, &path).await?, Some(vec![1]));
    Ok(())
}

#[tokio::test]
async fn read_slot_bounds_idle_bindings() -> Result<()> {
    let (_reader, db, _temp) = new_test_db().await?;
    let query = StatementSlot::new(&db.connection(), POINT_METADATA);
    let statement = query.checkout().await?;
    query.recycle(statement, MAX_CACHED_BINDING_BYTES);
    assert!(query.idle.lock().unwrap().is_some());
    let statement = query.checkout().await?;
    query.recycle(statement, MAX_CACHED_BINDING_BYTES + 1);
    assert!(query.idle.lock().unwrap().is_none());
    Ok(())
}

tokio::task_local! {
    static PREPARES: Cell<usize>;
}

pub(super) fn record_prepare() {
    let _ = PREPARES.try_with(|count| count.set(count.get() + 1));
}

#[tokio::test]
async fn scans_rebind_ranges_and_release_early_and_overlapping_cursors() -> Result<()> {
    let (reader, db, _temp) = new_test_db().await?;
    let conn = db.connection();
    insert_block(
        &conn,
        BlockRow::builder()
            .height(1)
            .hash(new_mock_block_hash(1))
            .build(),
    )
    .await?;
    let write = state_callbacks(&conn).0;
    for (id, path) in [(1, vec![1, 1]), (1, vec![1, 2]), (2, vec![1, 2])] {
        write((
            (id, 1, None),
            id,
            path,
            vec![0; id as usize],
            false,
            None,
            None,
        ))
        .await
        .unwrap();
    }
    let view = reader.connection().await?;
    let (_, open, next, exists) = state_callbacks(&view);
    let keys = key_callbacks(&view);
    PREPARES
        .scope(Cell::new(0), async {
            let first = open(1, vec![1], vec![2]);
            PREPARES.with(|n| assert_eq!(n.get(), 0));
            let (first, row) = next(first).await.unwrap().unwrap();
            assert_eq!(row, (vec![1, 1], 1, None, None));
            let other = open(2, vec![1], vec![2]);
            let (other, row) = next(other).await.unwrap().unwrap();
            assert_eq!(row, (vec![1, 2], 2, None, None));
            assert!(next(other).await.unwrap().is_none());
            let (_, row) = next(first).await.unwrap().unwrap();
            assert_eq!(row.0, vec![1, 2]);
            assert!(next(open(2, vec![1], vec![1, 2])).await.unwrap().is_none());
            PREPARES.with(|n| assert_eq!(n.get(), 2));

            assert!(exists(1, vec![1], vec![2]).await.unwrap());
            assert!(!exists(2, vec![1], vec![1, 2]).await.unwrap());
            assert!(exists(2, vec![1, 2], vec![2]).await.unwrap());
            PREPARES.with(|n| assert_eq!(n.get(), 3));

            let range = (vec![1], false, Some(vec![2]));
            let (first, path) = keys.1(keys.0(1, range.clone(), false))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(path, vec![1, 1]);
            let (other, path) = keys.1(keys.0(2, range.clone(), false))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(path, vec![1, 2]);
            drop(other);
            let (again, path) = keys.1(keys.0(1, range.clone(), false))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(path, vec![1, 1]);
            drop(again);
            assert_eq!(keys.1(first).await.unwrap().unwrap().1, vec![1, 2]);
            PREPARES.with(|n| assert_eq!(n.get(), 5));

            let boundary = (vec![1, 1], true, Some(vec![2]));
            let (inclusive, path) = keys.1(keys.0(1, boundary, false)).await.unwrap().unwrap();
            assert_eq!(path, vec![1, 1]);
            drop(inclusive);
            assert_eq!(
                keys.1(keys.0(1, range.clone(), true))
                    .await
                    .unwrap()
                    .unwrap()
                    .1,
                vec![1, 2]
            );
            assert_eq!(
                keys.1(keys.0(1, range, false)).await.unwrap().unwrap().1,
                vec![1, 1]
            );
            PREPARES.with(|n| assert_eq!(n.get(), 5));
        })
        .await;
    write(((1, 1, None), 0, vec![1, 1], vec![], true, None, None))
        .await
        .unwrap();
    assert!(!exists(1, vec![1], vec![1, 2]).await.unwrap());
    let mut checkpoint = conn.query("PRAGMA wal_checkpoint(TRUNCATE)", ()).await?;
    assert_eq!(checkpoint.next().await?.unwrap().get::<u64>(0)?, 0);
    Ok(())
}

#[tokio::test]
async fn scan_slots_bound_both_blobs_and_discard_decode_failures() -> Result<()> {
    let (_reader, db, _temp) = new_test_db().await?;
    let conn = db.connection();
    let (_, open, next, exists) = state_callbacks(&conn);
    let keys = key_callbacks(&conn);
    PREPARES
        .scope(Cell::new(0), async {
            let half = MAX_CACHED_BINDING_BYTES / 2;
            for (extra, count) in [(0, 3), (1, 3), (0, 6)] {
                let lo = vec![1; half];
                let hi = vec![2; half + extra];
                assert!(!exists(1, lo.clone(), hi.clone()).await.unwrap());
                assert!(
                    next(open(1, lo.clone(), hi.clone()))
                        .await
                        .unwrap()
                        .is_none()
                );
                assert!(
                    keys.1(keys.0(1, (lo, false, Some(hi)), false))
                        .await
                        .unwrap()
                        .is_none()
                );
                PREPARES.with(|n| assert_eq!(n.get(), count));
            }
        })
        .await;
    let slot = Arc::new(StatementSlot::new(
        &conn,
        "SELECT NULL WHERE length(:lo) > 0",
    ));
    let mut scan = Scan::pooled(slot.clone(), &[1], &[]);
    scan.start(vec![(":lo".into(), Value::Blob(vec![1]))])
        .await?;
    assert!(scan.next(|row| row.get::<i64>(0)).await.is_err());
    drop(scan);
    assert!(slot.idle.lock().unwrap().is_none());
    Ok(())
}

#[tokio::test]
async fn footprint_statements_rebind_payers_and_follow_savepoints() -> Result<()> {
    let (_reader, db, _temp) = new_test_db().await?;
    let conn = db.connection();
    insert_block(
        &conn,
        BlockRow::builder()
            .height(1)
            .hash(new_mock_block_hash(1))
            .build(),
    )
    .await?;
    conn.execute(
        "INSERT INTO signers (id, height) VALUES (71, 1), (72, 1)",
        (),
    )
    .await?;
    let (total, _, apply, ..) = footprint_callbacks(&conn);
    PREPARES
        .scope(Cell::new(0), async {
            assert_eq!(total(71).await.unwrap(), None);
            apply(71, 10).await.unwrap();
            conn.execute("SAVEPOINT change", ()).await?;
            apply(71, -10).await.unwrap();
            assert_eq!(total(71).await.unwrap(), None);
            apply(72, 12).await.unwrap();
            apply(72, -2).await.unwrap();
            assert_eq!(total(72).await.unwrap(), Some(10));
            conn.execute_batch("ROLLBACK TO change; RELEASE change")
                .await?;
            assert_eq!(total(71).await.unwrap(), Some(10));
            assert_eq!(total(72).await.unwrap(), None);
            apply(71, -11).await.unwrap();
            assert_eq!(total(71).await.unwrap(), None);
            PREPARES.with(|n| assert_eq!(n.get(), 3));
            Ok(())
        })
        .await
}

#[tokio::test]
async fn dispatch_rebinds_addresses_and_reads_replaced_bytecode_after_rollback() -> Result<()> {
    let (_reader, db, _temp) = new_test_db().await?;
    let conn = db.connection();
    insert_block(
        &conn,
        BlockRow::builder()
            .height(1)
            .hash(new_mock_block_hash(1))
            .build(),
    )
    .await?;
    let (_, insert, find, _, bytes, ..) = contract_callbacks(&conn);
    PREPARES
        .scope(Cell::new(0), async {
            let first = ("first".to_owned(), 1, 4);
            assert_eq!(find(first.clone()).await.unwrap(), None);
            conn.execute("SAVEPOINT change", ()).await?;
            let id = insert((first.0.clone(), 1, 4, 1, vec![1], None))
                .await
                .unwrap();
            assert_eq!(find(first.clone()).await.unwrap(), Some(id));
            assert_eq!(bytes(id).await.unwrap(), Some(vec![1]));
            conn.execute_batch("ROLLBACK TO change; RELEASE change")
                .await?;
            assert_eq!(find(first).await.unwrap(), None);
            assert_eq!(bytes(id).await.unwrap(), None);
            let new = insert(("second".into(), 1, 5, 2, vec![2; 2], None))
                .await
                .unwrap();
            assert_eq!(find(("second".into(), 1, 5)).await.unwrap(), Some(new));
            assert_eq!(bytes(new).await.unwrap(), Some(vec![2; 2]));
            PREPARES.with(|n| assert_eq!(n.get(), 2));
            Ok(())
        })
        .await
}
