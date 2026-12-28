use std::collections::HashMap;
#[cfg(test)]
use std::slice;

use crate::protocol::coordinator::linked::PreparedTransaction;
use crate::protocol::coordinator::selection::ExecutionSelection;
use anyhow::Result;
use bitcoin::{Transaction as BitcoinTransaction, Txid};
use futures_util::future::BoxFuture;
#[cfg(test)]
use indexer_types::Transaction;

use super::executor::RecognizedTransaction;

pub(super) struct MempoolPreparation {
    pub selection: ExecutionSelection,
    pub result: BoxFuture<'static, Result<Vec<RecognizedTransaction>>>,
}

struct Inactive {
    raw: BitcoinTransaction,
    suppressed: bool,
}

// A txid lives in exactly one map. Keeping recognized bytes beside their
// parsed form makes a proposal scan proportional to the candidate set.
#[derive(Default)]
pub struct Mempool {
    inactive: HashMap<Txid, Inactive>,
    candidates: HashMap<Txid, (BitcoinTransaction, PreparedTransaction)>,
}

impl Mempool {
    pub fn replace(&mut self, transactions: Vec<RecognizedTransaction>) {
        self.inactive.clear();
        self.candidates.clear();
        for transaction in transactions {
            self.insert(transaction);
        }
    }

    pub fn raw_inputs(&self) -> Vec<BitcoinTransaction> {
        self.inactive
            .values()
            .map(|entry| &entry.raw)
            .chain(self.candidates.values().map(|(raw, _)| raw))
            .cloned()
            .collect()
    }

    pub(super) fn candidate_txids(&self) -> impl Iterator<Item = Txid> {
        self.candidates.keys().copied()
    }

    pub(super) fn candidates(
        &self,
    ) -> impl Iterator<Item = (&Txid, &BitcoinTransaction, &PreparedTransaction)> {
        self.candidates
            .iter()
            .map(|(id, (raw, parsed))| (id, raw, parsed))
    }

    /// Preserve suppression when a handoff invalidates prior recognition.
    pub(super) fn clear_recognition(&mut self) {
        self.inactive
            .extend(self.candidates.drain().map(|(id, (raw, _))| {
                (
                    id,
                    Inactive {
                        raw,
                        suppressed: false,
                    },
                )
            }));
    }

    pub fn stage_snapshot(&mut self, transactions: &[BitcoinTransaction]) {
        self.inactive.clear();
        self.candidates.clear();
        for raw in transactions {
            self.stage(raw);
        }
    }

    pub fn stage(&mut self, raw: &BitcoinTransaction) {
        self.insert(RecognizedTransaction {
            raw: raw.clone(),
            parsed: None,
        });
    }

    pub fn insert(&mut self, transaction: RecognizedTransaction) -> bool {
        let RecognizedTransaction { raw, parsed } = transaction;
        let txid = raw.compute_txid();
        if let Some(parsed) = parsed {
            self.inactive.remove(&txid);
            self.candidates.insert(txid, (raw, parsed));
            true
        } else {
            self.candidates.remove(&txid);
            self.inactive.insert(
                txid,
                Inactive {
                    raw,
                    suppressed: false,
                },
            );
            false
        }
    }

    fn current(&self, txid: &Txid) -> Option<&BitcoinTransaction> {
        self.inactive
            .get(txid)
            .map(|entry| &entry.raw)
            .or_else(|| self.candidates.get(txid).map(|(raw, _)| raw))
    }

    pub fn finish(&mut self, transaction: RecognizedTransaction) -> bool {
        let RecognizedTransaction { raw, parsed } = transaction;
        let Some(parsed) = parsed else {
            return false;
        };
        let txid = raw.compute_txid();
        // A late result must neither revive a suppressed or removed input
        // nor overwrite a replacement witness with the same txid.
        if let Some(entry) = self.inactive.get(&txid) {
            if entry.suppressed || entry.raw != raw {
                return false;
            }
            self.inactive.remove(&txid);
        } else if self.candidates.get(&txid).map(|(current, _)| current) != Some(&raw) {
            return false;
        }
        self.candidates.insert(txid, (raw, parsed));
        true
    }

    pub fn contains_candidate(&self, raw: &BitcoinTransaction) -> bool {
        self.candidates
            .get(&raw.compute_txid())
            .is_some_and(|(current, _)| current == raw)
    }

    pub fn suppress(&mut self, txid: &Txid) {
        if let Some((raw, _)) = self.candidates.remove(txid) {
            self.inactive.insert(
                *txid,
                Inactive {
                    raw,
                    suppressed: true,
                },
            );
        } else if let Some(entry) = self.inactive.get_mut(txid) {
            entry.suppressed = true;
        }
    }

    pub fn reject(&mut self, raw: &BitcoinTransaction) {
        let txid = raw.compute_txid();
        if self.current(&txid) == Some(raw) {
            self.suppress(&txid);
        }
    }

    pub(crate) fn cache_proposal(&mut self, raw: &BitcoinTransaction, parsed: PreparedTransaction) {
        let txid = raw.compute_txid();
        // A proposal can introduce a new input, but cannot replace the
        // listener's witness or undo local suppression.
        if self.candidates.contains_key(&txid) {
            return;
        }
        if self
            .inactive
            .get(&txid)
            .is_some_and(|entry| entry.suppressed || entry.raw != *raw)
        {
            return;
        }
        let raw = self
            .inactive
            .remove(&txid)
            .map_or_else(|| raw.clone(), |entry| entry.raw);
        self.candidates.insert(txid, (raw, parsed));
    }

    pub fn remove(&mut self, txid: &Txid) {
        self.inactive.remove(txid);
        self.candidates.remove(txid);
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::{Network, Witness};

    use super::*;

    fn prepared(raw: BitcoinTransaction, recognized: bool) -> RecognizedTransaction {
        let parsed = recognized.then(|| {
            PreparedTransaction::fixture(Transaction {
                txid: raw.compute_txid(),
                index: 0,
                inputs: Vec::new(),
                op_return_raw: None,
            })
        });
        RecognizedTransaction { raw, parsed }
    }

    #[test]
    fn unrecognized_input_survives_candidate_filtering_until_removal() {
        let raw = genesis_block(Network::Regtest).txdata.remove(0);
        let txid = raw.compute_txid();
        let mut pool = Mempool::default();
        assert!(!pool.insert(prepared(raw.clone(), false)));
        assert!(pool.candidates.is_empty());
        assert_eq!(pool.current(&txid), Some(&raw));
        assert!(pool.insert(prepared(raw.clone(), true)));
        pool.clear_recognition();
        assert_eq!(pool.current(&txid), Some(&raw));
        pool.remove(&txid);
        assert!(pool.current(&txid).is_none());
        assert!(pool.candidates.is_empty());
    }

    #[test]
    fn changed_witness_replaces_raw_bytes_and_invalidates_old_recognition() {
        let raw = genesis_block(Network::Regtest).txdata.remove(0);
        let txid = raw.compute_txid();
        let mut replacement = raw.clone();
        replacement.input[0].witness = Witness::from_slice(&[b"new witness".as_slice()]);
        assert_eq!(replacement.compute_txid(), txid);
        let mut pool = Mempool::default();
        assert!(pool.insert(prepared(raw, true)));
        assert!(!pool.insert(prepared(replacement.clone(), false)));
        assert!(pool.candidates.is_empty());
        assert_eq!(pool.current(&txid), Some(&replacement));
    }

    #[test]
    fn snapshot_replaces_raw_inputs_and_candidates_together() {
        let raw = genesis_block(Network::Regtest).txdata.remove(0);
        let txid = raw.compute_txid();
        let mut pool = Mempool::default();
        pool.insert(prepared(raw.clone(), true));
        pool.replace(vec![prepared(raw, false)]);
        assert!(pool.candidates.is_empty());
        assert!(pool.current(&txid).is_some());
        pool.replace(Vec::new());
        assert!(pool.current(&txid).is_none());
    }
    #[test]
    fn late_recognition_cannot_restore_removed_or_suppressed_inputs() {
        let raw = genesis_block(Network::Regtest).txdata.remove(0);
        let txid = raw.compute_txid();
        let mut pool = Mempool::default();
        pool.stage_snapshot(slice::from_ref(&raw));
        pool.remove(&txid);
        assert!(!pool.finish(prepared(raw.clone(), true)));
        assert!(!pool.contains_candidate(&raw));
        pool.stage_snapshot(slice::from_ref(&raw));
        pool.suppress(&txid);
        assert!(!pool.finish(prepared(raw.clone(), true)));
        assert!(!pool.contains_candidate(&raw));
        assert_eq!(pool.current(&txid), Some(&raw));
        pool.stage(&raw);
        assert!(pool.finish(prepared(raw.clone(), true)));
        assert!(pool.contains_candidate(&raw));
    }

    #[test]
    fn stale_recognition_and_rejection_leave_replacement_witness_intact() {
        let raw = genesis_block(Network::Regtest).txdata.remove(0);
        let mut replacement = raw.clone();
        replacement.input[0].witness = Witness::from_slice(&[b"replacement".as_slice()]);
        let mut pool = Mempool::default();
        pool.stage(&raw);
        pool.stage(&replacement);
        assert!(!pool.finish(prepared(raw.clone(), true)));
        assert!(pool.finish(prepared(replacement.clone(), true)));
        pool.reject(&raw);
        assert!(!pool.contains_candidate(&raw));
        assert!(pool.contains_candidate(&replacement));
        pool.reject(&replacement);
        assert!(!pool.finish(prepared(replacement.clone(), true)));
        assert!(!pool.contains_candidate(&replacement));
    }

    #[test]
    fn proposal_cache_preserves_listener_witness_and_local_suppression() {
        let raw = genesis_block(Network::Regtest).txdata.remove(0);
        let mut other = raw.clone();
        other.input[0].witness = Witness::from_slice(&[b"proposal".as_slice()]);
        let mut pool = Mempool::default();
        pool.stage(&raw);
        pool.cache_proposal(&other, prepared(other.clone(), true).parsed.unwrap());
        assert!(!pool.contains_candidate(&other));
        assert!(pool.finish(prepared(raw.clone(), true)));
        pool.suppress(&raw.compute_txid());
        pool.cache_proposal(&raw, prepared(raw.clone(), true).parsed.unwrap());
        assert!(!pool.contains_candidate(&raw));
        pool.remove(&raw.compute_txid());
        pool.cache_proposal(&other, prepared(other.clone(), true).parsed.unwrap());
        assert!(pool.contains_candidate(&other));
        assert_eq!(pool.current(&other.compute_txid()), Some(&other));
    }

    #[test]
    fn late_results_and_proposals_cannot_displace_a_recognized_witness() {
        let raw = genesis_block(Network::Regtest).txdata.remove(0);
        let mut other = raw.clone();
        other.input[0].witness = Witness::from_slice(&[b"other".as_slice()]);
        let mut pool = Mempool::default();
        assert!(pool.insert(prepared(raw.clone(), true)));

        assert!(!pool.finish(prepared(other.clone(), true)));
        assert!(!pool.finish(prepared(raw.clone(), false)));
        pool.cache_proposal(&other, prepared(other.clone(), true).parsed.unwrap());
        assert!(pool.contains_candidate(&raw));
        assert!(!pool.contains_candidate(&other));
        assert!(pool.finish(prepared(raw.clone(), true)));
        assert_eq!(pool.raw_inputs(), vec![raw]);
    }

    #[test]
    fn clearing_recognition_keeps_raw_inputs_witnesses_and_suppression() {
        let raw = genesis_block(Network::Regtest).txdata.remove(0);
        let mut suppressed = raw.clone();
        suppressed.lock_time = LockTime::from_consensus(1);
        let mut replacement = raw.clone();
        replacement.input[0].witness = Witness::from_slice(&[b"listener".as_slice()]);
        let mut pool = Mempool::default();
        assert!(pool.insert(prepared(raw.clone(), true)));
        assert!(pool.insert(prepared(suppressed.clone(), true)));
        pool.suppress(&suppressed.compute_txid());
        pool.stage(&replacement);
        assert!(pool.finish(prepared(replacement.clone(), true)));

        pool.clear_recognition();
        assert_eq!(pool.candidate_txids().count(), 0);
        let mut inputs = pool.raw_inputs();
        inputs.sort_by_key(BitcoinTransaction::compute_txid);
        let mut expected = vec![replacement.clone(), suppressed.clone()];
        expected.sort_by_key(BitcoinTransaction::compute_txid);
        assert_eq!(inputs, expected);

        assert!(!pool.finish(prepared(raw.clone(), true)));
        assert!(!pool.finish(prepared(suppressed.clone(), true)));
        assert!(pool.finish(prepared(replacement.clone(), true)));
        let candidates: Vec<_> = pool
            .candidates()
            .map(|(txid, current, _)| (*txid, current.clone()))
            .collect();
        assert_eq!(candidates, vec![(replacement.compute_txid(), replacement)]);
    }
}
