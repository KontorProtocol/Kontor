//! Finality events for test observers.
//!
//! Canonical finality is the durable closure verdict
//! (`certified_history::finality`). This set only reconstructs the
//! `FinalityEvent`s that observers assert on. Production nodes run without
//! observation channels, so it is never built there and never selects rollback
//! work.

use anyhow::{Context, Result};
use bitcoin::{BlockHash, Txid};
use libsql::Connection;

use crate::consensus::Height;
use crate::consensus::finality_types::{
    FINALITY_WINDOW, FinalityEvent, UnfinalizedBatch, deadline_for, tracking_floor,
};
use crate::database::queries::{
    get_transaction_by_txid, min_unsettled_batch_tx_height, select_unfinalized_batches,
};
use crate::protocol::coordinator::v1::build_finality_events;

#[derive(Default)]
pub(super) struct FinalityObserver {
    batches: Vec<UnfinalizedBatch>,
}

impl FinalityObserver {
    pub(super) async fn reload(&mut self, conn: &Connection, tip: u64) -> Result<()> {
        self.batches = load_unfinalized_batches(conn, tip).await?;
        Ok(())
    }

    pub(super) fn record(&mut self, batch: UnfinalizedBatch) {
        if !batch.txids.is_empty() {
            self.batches.push(batch);
        }
    }

    #[cfg(test)]
    pub(super) fn tracked(&self) -> &[UnfinalizedBatch] {
        &self.batches
    }

    /// Render every verdict whose deadline has passed at `tip`. A failed read
    /// leaves the tracked set intact, so the next tip move retries.
    pub(super) async fn check(
        &mut self,
        conn: &Connection,
        tip: u64,
    ) -> Result<Vec<FinalityEvent>> {
        let mut events = Vec::new();

        // ONE definition of the evaluation order, established before anything reads
        // the set. `from_anchor` is taken from the FIRST failing batch, which is the
        // minimal failing anchor only because `anchor_height` is the PRIMARY key
        // here; sorting by `consensus_height` alone would silently break it. Sorting
        // in place means the probe and the partition below cannot disagree, rather
        // than sorting twice and asserting afterwards that they matched.
        self.batches
            .sort_by_key(|b| (b.anchor_height, b.consensus_height));

        // PROBE BEFORE TAKING THE SET APART. `missing_txids` is fallible, and
        // draining first would mean an unreadable table costs us the whole tracking
        // set — every pending deadline gone from memory, which is the #515 hole
        // reopened by the very code meant to close it. Borrowing for the probe makes
        // the early return leave the tracked set exactly as it was, so the next tip
        // move simply retries.
        let missing_per_batch = probe_at_deadline(conn, &self.batches, tip).await?;

        // Every probe succeeded, so it is now safe to consume the set. The partition
        // is stable, so `at_deadline` inherits the sort above.
        let mut still_pending = Vec::new();
        let mut at_deadline = Vec::new();
        for batch in self.batches.drain(..) {
            if batch.deadline <= tip {
                at_deadline.push(batch);
            } else {
                still_pending.push(batch);
            }
        }

        let (built, surviving) = build_finality_events(
            &at_deadline,
            &missing_per_batch,
            std::mem::take(&mut still_pending),
        );
        events.extend(built);
        self.batches = surviving;
        // Every failing at-deadline batch folds into a single Rollback.
        debug_assert!(
            events
                .iter()
                .filter(|e| matches!(e, FinalityEvent::Rollback { .. }))
                .count()
                <= 1,
            "finality observation must emit at most one Rollback"
        );
        Ok(events)
    }
}

/// The batch's txids that did NOT confirm on Bitcoin by its deadline.
///
/// Deliberately takes no tip: the verdict must be a function of the batch and the
/// `blocks`/`transactions` tables alone. Testing only that `confirmed_height` is
/// SET would make it a function of WHEN a node evaluates instead — `confirmed_height
/// <= last_height` always holds (a block sets `last_height` before it executes), so
/// a tx confirmed one block past the deadline reads missing to a node evaluating at
/// the deadline and confirmed to one evaluating later. Two honest nodes then
/// disagree about the same batch and one rolls back while the other finalizes it.
///
/// Fallible on purpose. "No row" and "could not read the table" are different
/// facts: the first is a verdict, the second is this node's own I/O failing, and
/// folding them together turns a transient SQLITE_BUSY or WAL hiccup into a
/// consensus decision. The damage is not transient — the resulting rollback
/// deletes the transaction's row and the replay drops it from the batch, so it is
/// later re-executed as an unbatched block transaction at a different height than
/// every peer used, and nothing detects the divergence because the decided value
/// carries no state root. Propagating instead costs a retry on the next tip move —
/// but ONLY because `probe_at_deadline` runs this against a borrow before
/// `FinalityObserver::check` drains anything. Probing mid-drain would lose the
/// whole tracking set to a transient read error, which is #515 again from a new
/// direction.
/// This matches `execute_block`'s handling of the same query and the reasoning
/// already written down in `clear_on_rollback`.
async fn missing_txids(conn: &Connection, batch: &UnfinalizedBatch) -> Result<Vec<Txid>> {
    let mut missing = Vec::new();
    for txid in &batch.txids {
        let row = get_transaction_by_txid(conn, &txid.to_string())
            .await
            .with_context(|| format!("Failed to read transaction {txid} for a finality verdict"))?;
        let confirmed =
            row.is_some_and(|r| r.confirmed_height.is_some_and(|h| h <= batch.deadline));
        if !confirmed {
            missing.push(*txid);
        }
    }
    Ok(missing)
}

/// Probe every batch whose deadline has passed, in the caller's evaluation order.
///
/// Borrows rather than consuming ON PURPOSE. This is the only fallible step in the
/// verdict, and doing it against a borrow is what lets `FinalityObserver::check`
/// fail without having already dismantled its own tracking set.
async fn probe_at_deadline(
    conn: &Connection,
    batches: &[UnfinalizedBatch],
    tip: u64,
) -> Result<Vec<Vec<Txid>>> {
    // Takes `batches` ALREADY in evaluation order (`FinalityObserver::check` sorts in
    // place before calling) and filters stably, so the results line up with the
    // caller's partition by construction rather than by a second sort that has to
    // agree.
    let mut missing_per_batch = Vec::new();
    for batch in batches.iter().filter(|b| b.deadline <= tip) {
        missing_per_batch.push(missing_txids(conn, batch).await?);
    }
    Ok(missing_per_batch)
}

/// Reload the inclusive deadline window and any older unsettled batches.
/// Unlike a post-verdict observer, this can include a batch due at this tip.
pub(super) async fn load_unfinalized_batches(
    conn: &Connection,
    tip: u64,
) -> Result<Vec<UnfinalizedBatch>> {
    // A crash after the tip advances can leave earlier deadlines unsettled.
    // Propagate probe errors so a retry can restore the entire pending range.
    let floor = min_unsettled_batch_tx_height(conn, FINALITY_WINDOW)
        .await
        .context("Failed to probe the unsettled-batch floor")?
        .map_or(tracking_floor(tip), |oldest| {
            oldest.min(tracking_floor(tip))
        });
    let rows = select_unfinalized_batches(conn, floor)
        .await
        .context("Failed to query unfinalized batches")?;
    let mut batches = Vec::with_capacity(rows.len());
    for row in rows {
        let anchor_hash = row
            .anchor_hash
            .parse::<BlockHash>()
            .with_context(|| format!("Bad anchor hash for batch {}", row.consensus_height))?;
        let txids = row
            .txids
            .iter()
            .map(|t| t.parse::<Txid>())
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("Bad txid for batch {}", row.consensus_height))?;
        batches.push(UnfinalizedBatch {
            consensus_height: Height::new(row.consensus_height),
            anchor_height: row.anchor_height,
            anchor_hash,
            txids,
            deadline: deadline_for(row.anchor_height),
        });
    }
    Ok(batches)
}

#[cfg(test)]
mod tests {
    use super::{
        UnfinalizedBatch, build_finality_events, load_unfinalized_batches, missing_txids,
        probe_at_deadline,
    };
    use crate::consensus::Height;
    use crate::consensus::finality_types::FinalityEvent;
    use crate::database::queries::{confirm_transaction, insert_block, insert_transaction};
    use crate::test_utils::{new_mock_block_hash, new_test_db};
    use bitcoin::hashes::Hash;
    use bitcoin::{BlockHash, Txid};

    fn txid(n: u8) -> Txid {
        Txid::from_byte_array([n; 32])
    }

    /// A tracked batch at `anchor`, deadline `anchor + 6`, carrying `txids`.
    fn batch(consensus_height: u64, anchor: u64, txids: &[u8]) -> UnfinalizedBatch {
        UnfinalizedBatch {
            consensus_height: Height::new(consensus_height),
            anchor_height: anchor,
            anchor_hash: BlockHash::all_zeros(),
            txids: txids.iter().copied().map(txid).collect(),
            deadline: anchor + 6,
        }
    }

    /// Flattens `missing` for the assertions that only care about the union. The
    /// per-batch attribution itself is asserted by
    /// `every_missing_txid_is_attributed_to_its_own_batch`.
    fn rollback_of(events: &[FinalityEvent]) -> (u64, Vec<Height>, Vec<Txid>) {
        let mut found = events.iter().filter_map(|e| match e {
            FinalityEvent::Rollback {
                from_anchor,
                invalidated_batches,
                missing,
            } => Some((
                *from_anchor,
                invalidated_batches.clone(),
                missing.iter().flat_map(|m| m.txids.clone()).collect(),
            )),
            _ => None,
        });
        let first = found.next().expect("expected a Rollback event");
        assert!(found.next().is_none(), "expected exactly one Rollback");
        first
    }

    fn finalized_heights(events: &[FinalityEvent]) -> Vec<Height> {
        events
            .iter()
            .filter_map(|e| match e {
                FinalityEvent::BatchFinalized {
                    consensus_height, ..
                } => Some(*consensus_height),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn all_confirmed_finalizes_every_batch_and_rolls_back_nothing() {
        let at_deadline = vec![batch(1, 100, &[1]), batch(2, 100, &[2])];
        let missing = vec![vec![], vec![]];
        let pending = vec![batch(3, 105, &[3])];

        let (events, surviving) = build_finality_events(&at_deadline, &missing, pending);

        assert_eq!(
            finalized_heights(&events),
            vec![Height::new(1), Height::new(2)]
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, FinalityEvent::Rollback { .. }))
        );
        assert_eq!(surviving.len(), 1, "pending batch must stay tracked");
    }

    /// The #515 shape: two non-empty batches sharing one anchor, both failing.
    /// A per-batch exclusion set would empty one and leave the other full, so the
    /// replay re-arms the same deadline and the rollback never converges.
    #[test]
    fn exclusion_set_unions_every_failing_batch_in_the_band() {
        let at_deadline = vec![batch(557, 312469, &[1, 2, 3]), batch(628, 312469, &[4, 5])];
        let missing = vec![vec![txid(1), txid(2), txid(3)], vec![txid(4), txid(5)]];

        let (events, _) = build_finality_events(&at_deadline, &missing, Vec::new());
        let (from_anchor, invalidated, excluded) = rollback_of(&events);

        assert_eq!(from_anchor, 312469);
        assert_eq!(invalidated, vec![Height::new(557), Height::new(628)]);
        assert_eq!(
            excluded,
            vec![txid(1), txid(2), txid(3), txid(4), txid(5)],
            "both failing batches' txids must be excluded"
        );
    }

    /// A batch that PASSES but sorts at or after the first failure is still torn
    /// out by the rollback, so it must be invalidated rather than finalized —
    /// announcing it as final would contradict the rollback in the same pass.
    #[test]
    fn passing_batch_after_the_first_failure_is_invalidated_not_finalized() {
        let at_deadline = vec![
            batch(10, 100, &[1]), // passes, before the failure
            batch(11, 101, &[2]), // fails
            batch(12, 102, &[3]), // passes, but after
        ];
        let missing = vec![vec![], vec![txid(2)], vec![]];

        let (events, _) = build_finality_events(&at_deadline, &missing, Vec::new());
        let (from_anchor, invalidated, _) = rollback_of(&events);
        let finalized = finalized_heights(&events);

        assert_eq!(from_anchor, 101);
        assert_eq!(finalized, vec![Height::new(10)]);
        assert_eq!(invalidated, vec![Height::new(11), Height::new(12)]);
        for h in &finalized {
            assert!(
                !invalidated.contains(h),
                "{h} was both finalized and invalidated"
            );
        }
    }

    /// A PASSING batch that shares the failing batch's ANCHOR is torn out by the
    /// same rollback: the truncation goes to `from_anchor - 1`, deleting its
    /// anchor block, and the replay reloads everything anchored at or above
    /// `from_anchor`. Sorting puts it before the failure (lower consensus
    /// height), but index order is not the finalize boundary — anchor order is.
    /// Finalizing it would announce permanence for state the same pass deletes.
    #[test]
    fn passing_batch_sharing_the_failing_anchor_is_invalidated_not_finalized() {
        let at_deadline = vec![
            batch(10, 100, &[1]), // passes, same anchor as the failure
            batch(11, 100, &[2]), // fails
        ];
        let missing = vec![vec![], vec![txid(2)]];

        let (events, _) = build_finality_events(&at_deadline, &missing, Vec::new());
        let (from_anchor, invalidated, excluded) = rollback_of(&events);

        assert_eq!(from_anchor, 100);
        assert!(
            finalized_heights(&events).is_empty(),
            "a batch the rollback is about to tear out must not be finalized"
        );
        assert_eq!(invalidated, vec![Height::new(10), Height::new(11)]);
        assert_eq!(
            excluded,
            vec![txid(2)],
            "the passing batch replays in full — no exclusions for it"
        );
    }

    /// `from_anchor` comes from the first FAILING batch, which is minimal among
    /// failures only because `anchor_height` is the primary sort key.
    #[test]
    fn from_anchor_skips_passing_batches_at_lower_anchors() {
        let at_deadline = vec![batch(20, 100, &[1]), batch(21, 101, &[2])];
        let missing = vec![vec![], vec![txid(2)]];

        let (events, _) = build_finality_events(&at_deadline, &missing, Vec::new());
        let (from_anchor, _, _) = rollback_of(&events);

        assert_eq!(from_anchor, 101, "the passing batch at 100 must survive");
    }

    #[test]
    fn pending_batches_at_or_above_the_anchor_are_invalidated() {
        let at_deadline = vec![batch(30, 200, &[1])];
        let missing = vec![vec![txid(1)]];
        let pending = vec![
            batch(31, 199, &[2]),
            batch(32, 200, &[3]),
            batch(33, 201, &[4]),
        ];

        let (events, surviving) = build_finality_events(&at_deadline, &missing, pending);
        let (_, invalidated, _) = rollback_of(&events);

        assert_eq!(
            surviving
                .iter()
                .map(|b| b.consensus_height)
                .collect::<Vec<_>>(),
            vec![Height::new(31)],
            "only the batch anchored below from_anchor survives"
        );
        assert_eq!(
            invalidated,
            vec![Height::new(30), Height::new(32), Height::new(33)]
        );
    }

    /// The determinism property: a tx confirmed AFTER the deadline must read as
    /// missing no matter how far the tip has since advanced. Testing only that
    /// `confirmed_height` is set would make the verdict depend on when a node
    /// happens to evaluate, and two honest nodes would diverge.
    #[tokio::test]
    async fn confirmation_is_bounded_by_the_deadline() {
        let (_reader, writer, _dir) = new_test_db().await.unwrap();
        let conn = writer.connection();

        // Batch anchored at 10 → deadline 16. One tx confirms at 16 (in time),
        // the other at 17 (one block late).
        for height in [10, 16, 17] {
            insert_block(
                &conn,
                indexer_types::BlockRow::builder()
                    .height(height)
                    .hash(new_mock_block_hash(height as u32))
                    .relevant(true)
                    .build(),
            )
            .await
            .unwrap();
        }
        for (n, confirmed_at) in [(1u8, 16u64), (2u8, 17u64)] {
            insert_transaction(
                &conn,
                indexer_types::TransactionRow::builder()
                    .height(10)
                    .txid(txid(n).to_string())
                    .build(),
            )
            .await
            .unwrap();
            confirm_transaction(&conn, &txid(n).to_string(), confirmed_at, 0)
                .await
                .unwrap();
        }

        let b = batch(500, 10, &[1, 2]);
        assert_eq!(b.deadline, 16);
        assert_eq!(
            missing_txids(&conn, &b).await.expect("probe must read"),
            vec![txid(2)],
            "the tx confirmed at deadline+1 must count as missing"
        );

        // The same batch against the same tables gives the same answer regardless
        // of how far the chain has moved on — there is no tip input at all.
        assert_eq!(
            missing_txids(&conn, &b).await.expect("probe must read"),
            vec![txid(2)]
        );
    }

    #[tokio::test]
    async fn a_txid_with_no_row_counts_as_missing() {
        let (_reader, writer, _dir) = new_test_db().await.unwrap();
        let conn = writer.connection();
        let b = batch(500, 10, &[9]);
        assert_eq!(
            missing_txids(&conn, &b).await.expect("probe must read"),
            vec![txid(9)]
        );
    }

    /// "No row" is a verdict; "could not read the table" is this node's own I/O
    /// failing. Folding the second into the first turns a transient DB fault into a
    /// consensus rollback that excludes a transaction which DID confirm — and the
    /// damage outlives the fault, because the replay drops that tx and it is later
    /// re-executed as an unbatched block transaction at a height no peer used.
    /// Nothing detects the divergence: the decided value carries no state root.
    #[tokio::test]
    async fn an_unreadable_table_yields_an_error_not_a_verdict() {
        let (_reader, writer, _dir) = new_test_db().await.unwrap();
        let conn = writer.connection();

        // Stand-in for any read failure: with the table gone, the query errors
        // rather than returning "no such transaction".
        conn.execute("DROP TABLE transactions", ())
            .await
            .expect("drop transactions");

        let b = batch(500, 10, &[1]);
        assert!(
            missing_txids(&conn, &b).await.is_err(),
            "a failed read must propagate — reporting the txid as missing would \
             render a consensus verdict on a table this node could not read"
        );
    }

    /// The rehydration floor extension exists to re-arm batches whose deadline
    /// passed with no verdict rendered (a crash inside one drain). Folding a
    /// failed probe into "use the plain window floor" silently narrows the
    /// tracking band — dropping exactly those crash-window batches from tracking,
    /// permanently, since every later reload repeats the same fold. A failed read
    /// is recoverable by restart; a silently narrowed band is not.
    #[tokio::test]
    async fn a_failed_floor_probe_is_an_error_not_a_narrower_band() {
        let (_reader, writer, _dir) = new_test_db().await.unwrap();
        let conn = writer.connection();

        // Break ONLY the probe's query: it reads `height`, which nothing else on
        // the rehydration path touches (the `executed_batch_txids` view carries
        // batch_height/txid/id).
        conn.execute(
            "ALTER TABLE transactions RENAME COLUMN height TO height_hidden",
            (),
        )
        .await
        .expect("rename column");

        assert!(
            load_unfinalized_batches(&conn, 100).await.is_err(),
            "a failed floor probe must propagate — rehydrating from a silently \
             narrowed band drops crash-window batches from tracking permanently"
        );
    }

    /// `FinalityObserver::check` sorts the tracking set IN PLACE once and both the probe and
    /// the partition then walk that same order — so they agree by construction rather
    /// than by a second sort that has to match. This pins the two properties that
    /// makes rest on: the probe filters by deadline, and it preserves input order.
    ///
    /// It matters because `from_anchor` is taken from the first failure. If the probe
    /// reordered relative to the partition, verdicts would land against the wrong
    /// batches and the rollback would target the wrong anchor.
    #[tokio::test]
    async fn the_probe_filters_by_deadline_and_preserves_input_order() {
        let (_reader, writer, _dir) = new_test_db().await.unwrap();
        let conn = writer.connection();

        // As `FinalityObserver::check` hands it over: already in evaluation order.
        let mut tracked = vec![
            batch(502, 30, &[3]),
            batch(500, 20, &[1]),
            batch(500, 10, &[2]),
        ];
        tracked.sort_by_key(|b| (b.anchor_height, b.consensus_height));

        let probed = probe_at_deadline(&conn, &tracked, 999)
            .await
            .expect("probe must read");
        let probed_txids: Vec<_> = probed.into_iter().map(|m| m[0]).collect();
        let expected: Vec<_> = tracked.iter().map(|b| b.txids[0]).collect();
        assert_eq!(
            probed_txids, expected,
            "the probe must return results in the caller's order, ties included"
        );

        // Only the batches whose deadline has passed. `batch(_, anchor, _)` sets
        // deadline = anchor + 6, so a tip of 26 covers anchor 20 but not 30.
        let due = probe_at_deadline(&conn, &tracked, 26)
            .await
            .expect("probe must read");
        assert_eq!(
            due.len(),
            2,
            "only the two at-deadline batches may be probed"
        );
    }
}
