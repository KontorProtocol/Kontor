use anyhow::Result;
use indexer_types::BlockRow;

use super::{
    MAX_CACHED_BINDING_BYTES, POINT_METADATA, PreparedRead, footprint_callbacks, point_callbacks,
    state_callbacks,
};
use crate::database::queries::{insert_block, latest_live_deposit};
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
    let query = PreparedRead::new(&db.connection(), POINT_METADATA);
    let statement = query.checkout().await?;
    query.recycle(statement, MAX_CACHED_BINDING_BYTES);
    assert!(query.idle.lock().unwrap().is_some());
    let statement = query.checkout().await?;
    query.recycle(statement, MAX_CACHED_BINDING_BYTES + 1);
    assert!(query.idle.lock().unwrap().is_none());
    Ok(())
}
