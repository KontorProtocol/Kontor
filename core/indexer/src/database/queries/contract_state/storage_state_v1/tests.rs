use std::sync::Mutex;

use anyhow::Result;
use indexer_types::BlockRow;

use super::{MAX_CACHED_BINDING_BYTES, StateWriter, state_callbacks};
use crate::database::queries::{get_checkpoint_latest, insert_block};
use crate::protocol::storage_state::StateWrite;
use crate::test_utils::{new_mock_block_hash, new_test_db};

fn row(value_len: usize) -> StateWrite {
    (
        (1, 1, None),
        value_len as u64,
        vec![0],
        vec![1; value_len],
        false,
        None,
        None,
    )
}

#[tokio::test]
async fn state_writer_only_retains_small_successful_statements() -> Result<()> {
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
    let writer = StateWriter {
        conn: conn.clone(),
        idle: Mutex::default(),
    };
    // A one-byte path puts this value just beyond the cache threshold.
    assert_eq!(writer.write(row(MAX_CACHED_BINDING_BYTES)).await?, 1);
    assert!(writer.idle.lock().unwrap().is_none());
    assert_eq!(writer.write(row(MAX_CACHED_BINDING_BYTES - 1)).await?, 1);
    assert!(writer.idle.lock().unwrap().is_some());
    let saved = get_checkpoint_latest(&conn).await?.unwrap().hash;

    let read_only = reader.connection().await?;
    let other = state_callbacks(&read_only).0;
    assert!(other(row(8)).await.unwrap_err().contains("readonly"));
    assert_eq!(get_checkpoint_latest(&conn).await?.unwrap().hash, saved);

    let mut invalid = row(8);
    invalid.6 = Some(1); // Deposit gas without a depositor violates the table CHECK.
    assert!(
        writer
            .write(invalid)
            .await
            .unwrap_err()
            .to_string()
            .contains("CHECK constraint failed")
    );
    assert!(writer.idle.lock().unwrap().is_none());
    assert_eq!(get_checkpoint_latest(&conn).await?.unwrap().hash, saved);

    assert_eq!(writer.write(row(8)).await?, 1);
    assert_ne!(get_checkpoint_latest(&conn).await?.unwrap().hash, saved);
    Ok(())
}

mod benchmark;
