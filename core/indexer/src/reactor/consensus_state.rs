use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use anyhow::{Context, Result, ensure};
use libsql::Connection;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use super::batches::batch_is_ordered;
use super::finality_observer::FinalityObserver;
use super::mempool::Mempool;
use super::mempool_fee_index::MempoolFeeIndex;
use super::transport::Engine;

use malachitebft_app_channel::app::streaming::{StreamContent, StreamId, StreamMessage};
use malachitebft_app_channel::app::types::LocallyProposedValue;
use malachitebft_app_channel::app::types::core::Round;
use malachitebft_core_types::{HeightParams, LinearTimeouts};

use prost::Message;

use crate::bitcoin_follower::block::BlockInput;
use crate::consensus::codec::decode_commit_certificate;
use crate::consensus::finality_types::*;
use crate::consensus::signing::PublicKey;
use crate::consensus::{
    Address, CommitCertificate, Ctx, Genesis, Height, PartStreamsMap, ProposalData, ProposalFin,
    ProposalInit, ProposalPart, ProposalParts, Validator, ValidatorSet, Value, proto,
};
use crate::database::certified_history::{self, Status, eras};
use crate::database::queries::{
    consumed_outpoints, get_checkpoint_latest, min_unsettled_batch_tx_height,
    select_block_at_height, select_existing_txids,
};
use crate::protocol::coordinator::certified_input::EraContext;
pub use crate::protocol::coordinator::decision::DeferredDecision;

const MAX_EARLY_PROPOSALS: usize = 16;
const MAX_UNVERIFIED_EARLY_PROPOSALS: usize = 4;
const MAX_EARLY_PROPOSAL_BYTES: usize = 8 * 1024 * 1024;

/// Result from processing a consensus message.
pub enum ConsensusResult {
    /// No action needed by the reactor.
    None,
    /// A batch was decided and executed — the reactor should emit a websocket event.
    BatchProcessed { txids: Vec<String> },
}

/// All consensus-related state for the reactor.
pub struct ConsensusState {
    pub(super) promotion_floor: Option<u64>,
    pub(crate) protocol_context: EraContext,
    pub address: Address,
    pub mempool: Mempool,
    /// Mempool-based fee estimator. Owned by ConsensusState; the reactor's
    /// mempool event loop mutates it directly, and `validate_transaction`
    /// borrows it via `&MempoolFeeIndex` from the call site.
    pub mempool_fee_index: MempoolFeeIndex,
    pub current_height: Height,
    pub current_round: Round,
    pub round_started_at: Instant,
    // The round's proposer, exactly as the engine chose it in StartedRound. Used
    // to authenticate proposal parts. It MUST come from the engine, not be
    // recomputed via `select_proposer`: the validator set is refreshed on every
    // block decision (order not canonical), so a recomputation done at
    // proposal-receipt time can disagree with the choice the engine made at
    // round start — a flaky "wrong proposer" rejection that stalls consensus.
    pub current_proposer: Option<Address>,
    // Reassembles received proposal-part streams so the whole proposal can be
    // authenticated (proposer + Fin signature) before any of it is trusted.
    pub part_streams: PartStreamsMap,

    // Blocks received from the poller, keyed by height. Consumed when a
    // Value::Block decision is finalized.
    pub pending_blocks: BTreeMap<u64, BlockInput>,

    // Cached validator set — updated after each block decision.
    // Used by height_params() to provide Malachite with the current set.
    pub current_validator_set: ValidatorSet,

    // Observation channels (optional, for testing)
    pub observation: Option<ObservationChannels>,

    // Consensus timeouts — defaults to LinearTimeouts::default() (3s propose).
    pub timeouts: LinearTimeouts,

    // A decided block may arrive after its certificate; finish its lifecycle
    // before choosing the next height's validator set.
    pub pending_next_height: Option<(Height, tokio::sync::oneshot::Sender<HeightParams<Ctx>>)>,
    pub early_proposals: Vec<(ProposalParts, usize)>,

    pub(super) engine: Engine,
    pub validator_index: Option<usize>,
}

pub struct ObservationChannels {
    pub decided_tx: mpsc::Sender<DecidedBatch>,
    pub finality_tx: mpsc::Sender<FinalityEvent>,
    pub state_tx: mpsc::Sender<StateEvent>,
    finality: FinalityObserver,
}

impl ObservationChannels {
    pub fn new(
        decided_tx: mpsc::Sender<DecidedBatch>,
        finality_tx: mpsc::Sender<FinalityEvent>,
        state_tx: mpsc::Sender<StateEvent>,
    ) -> Self {
        Self {
            decided_tx,
            finality_tx,
            state_tx,
            finality: FinalityObserver::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn tracked_finality(&self) -> &[UnfinalizedBatch] {
        self.finality.tracked()
    }
}

/// Authenticate a reassembled proposal: its `Init` proposer must be
/// `expected_proposer` (the proposer the ENGINE selected for this round), and the
/// `Fin` signature must cover `(height, round, data)` under that proposer's key.
///
/// The proposer identity is passed IN, never recomputed here via
/// `select_proposer`: the validator set is refreshed on every block decision and
/// carries no canonical order, so recomputing at proposal-receipt time races the
/// engine's round-start choice and rejects the genuine proposer. The public-key
/// lookup below is by address, so it is order-independent. Free function so the
/// check is unit-testable without a live `ConsensusState`.
pub(super) fn authenticate_proposal(
    validator_set: &ValidatorSet,
    expected_proposer: Address,
    parts: &ProposalParts,
) -> Result<(), String> {
    if parts.round == Round::Nil {
        return Err("proposal round is nil".to_string());
    }

    if parts.proposer != expected_proposer {
        return Err(format!(
            "wrong proposer: got {}, expected {expected_proposer}",
            parts.proposer
        ));
    }

    let fin = parts.fin().ok_or_else(|| "missing Fin part".to_string())?;
    let data = parts
        .data()
        .ok_or_else(|| "missing Data part".to_string())?;
    let proposer = validator_set
        .get_by_address(&parts.proposer)
        .ok_or_else(|| "proposer not in validator set".to_string())?;

    let hash = proposal_sign_hash(parts.height, parts.round, data);
    if proposer.public_key.verify(&hash, &fin.signature).is_err() {
        return Err("invalid proposal signature".to_string());
    }
    Ok(())
}

pub(super) fn proposal_sign_hash(height: Height, round: Round, data: &ProposalData) -> [u8; 32] {
    data.signing_digest(height, round)
}

pub(super) async fn certified_startup(
    conn: &Connection,
) -> Result<(EraContext, Height, ValidatorSet)> {
    let frontier = certified_history::frontier(conn).await?;
    ensure!(
        frontier.status == Status::Ready,
        "certified history unavailable"
    );
    ensure!(
        frontier.closed_height == frontier.authenticated_height,
        "unfinished certified closure must recover before consensus startup"
    );
    let protocol_context = frontier
        .context
        .context("missing certified protocol context")?;
    if frontier.closed_height > 0 {
        let recovered = certified_history::closure::recover(conn, frontier.closed_height).await?;
        let completed =
            certified_history::completion::completed(conn, frontier.closed_height).await?;
        ensure!(
            Some(completed.id()?) == frontier.closure_id
                && eras::next_context(conn, &completed).await? == protocol_context,
            "startup closure frontier differs"
        );
        ensure!(
            recovered.head == completed.stage_head && recovered.remaining.is_empty(),
            "startup stage chain differs from completed closure"
        );
        ensure!(
            certified_history::closure::canonical_position(conn, protocol_context.chain).await?
                == completed.output,
            "startup canonical state differs from completed closure"
        );
    }
    let next = frontier
        .closed_height
        .checked_add(1)
        .context("consensus height exhausted")?;
    let authority = certified_history::committee(conn, next).await?;
    ensure!(
        authority.context == protocol_context,
        "historical committee context differs"
    );
    authority.validate()?;
    let current_validator_set = ValidatorSet::try_new(
        authority
            .members
            .iter()
            .map(|member| {
                Ok(Validator::new(
                    PublicKey::from_bytes(member.key)?,
                    member.power,
                ))
            })
            .collect::<Result<Vec<_>>>()?,
    )?;
    Ok((protocol_context, Height::new(next), current_validator_set))
}

impl ConsensusState {
    pub(super) async fn new(
        conn: libsql::Connection,
        genesis: Genesis,
        address: Address,
        last_block_height: u64,
        engine: Engine,
        validator_index: Option<usize>,
        mempool_fee_index: MempoolFeeIndex,
    ) -> Result<Self> {
        let (protocol_context, current_height, current_validator_set) =
            certified_startup(&conn).await?;
        ensure!(
            genesis.validator_set == current_validator_set,
            "engine startup committee differs from certified authority"
        );

        // Divergence probe, diagnostic only. A batch-executed transaction still
        // unconfirmed below the finality window is past the point where a rollback
        // can act on it, and if it later confirms this node dedups where a peer
        // executes — same ops, different heights, forked checkpoints. Deliberately a
        // WARNING rather than a startup refusal: the predicate has legitimate
        // transient hits (a node stopped between a deadline passing and its check),
        // and bricking a healthy validator is worse than the fork it screens for.
        match min_unsettled_batch_tx_height(&conn, FINALITY_WINDOW).await {
            Ok(Some(height)) if height < tracking_floor(last_block_height) => warn!(
                height,
                floor = tracking_floor(last_block_height),
                "Unconfirmed batch transaction below the finality window — this node may have \
                 diverged from its peers; compare checkpoints and re-sync if they differ"
            ),
            Ok(_) => {}
            Err(e) => warn!(error = %e, "Divergence probe failed"),
        }

        Ok(Self {
            promotion_floor: None,
            protocol_context,
            address,
            mempool: Mempool::default(),
            mempool_fee_index,
            current_height,
            current_round: Round::new(0),
            round_started_at: Instant::now(),
            current_proposer: None,
            part_streams: PartStreamsMap::new(),
            pending_blocks: BTreeMap::new(),
            current_validator_set,
            observation: None,
            timeouts: LinearTimeouts::default(),
            pending_next_height: None,
            early_proposals: Vec::new(),
            engine,
            validator_index,
        })
    }

    pub(super) async fn refresh_finality_observation(
        &mut self,
        conn: &Connection,
        tip: u64,
    ) -> Result<()> {
        match &mut self.observation {
            Some(observation) => observation.finality.reload(conn, tip).await,
            None => Ok(()),
        }
    }

    pub(super) fn observe_finality_batch(&mut self, batch: UnfinalizedBatch) {
        if let Some(observation) = &mut self.observation {
            observation.finality.record(batch);
        }
    }

    /// Emit observed finality events for `tip`. Never selects rollback work.
    pub(super) async fn observe_finality(&mut self, conn: &Connection, tip: u64) -> Result<()> {
        let Some(observation) = &mut self.observation else {
            return Ok(());
        };
        for event in observation.finality.check(conn, tip).await? {
            let _ = observation.finality_tx.try_send(event);
        }
        Ok(())
    }

    fn validator_set(&self) -> ValidatorSet {
        self.current_validator_set.clone()
    }

    pub(super) fn height_params(&self) -> HeightParams<Ctx> {
        HeightParams::new(self.validator_set(), self.timeouts, None)
    }

    fn stream_id(&self) -> StreamId {
        let mut bytes = Vec::with_capacity(12);
        bytes.extend_from_slice(&self.current_height.as_u64().to_be_bytes());
        bytes.extend_from_slice(
            &self
                .current_round
                .as_u32()
                .expect("stream_id called during active round, current_round must not be Nil")
                .to_be_bytes(),
        );
        StreamId::new(bytes.into())
    }

    pub(super) async fn stream_proposal(
        &mut self,
        value: &LocallyProposedValue<Ctx>,
        pol_round: Round,
    ) -> Result<Vec<StreamMessage<ProposalPart>>> {
        let data_part = ProposalData::new(value.value.clone());

        // The Fin signature covers Init(height,round) + Data. `verify_proposal_parts`
        // recomputes the same preimage — keep both on `proposal_sign_hash` so they
        // cannot drift.
        let hash = proposal_sign_hash(value.height, value.round, &data_part);
        let round = value.round.as_u32().context("proposal round is nil")?;
        let signature = self
            .engine
            .sign_proposal_fin(
                value.height.as_u64(),
                round,
                value.value.descriptor().encode()?,
                hash,
            )
            .await?;

        let parts = vec![
            ProposalPart::Init(ProposalInit::new(
                value.height,
                value.round,
                pol_round,
                self.address,
            )),
            ProposalPart::Data(data_part),
            ProposalPart::Fin(ProposalFin::new(signature)),
        ];

        let stream_id = self.stream_id();
        let mut msgs = Vec::with_capacity(parts.len() + 1);

        for (seq, part) in parts.into_iter().enumerate() {
            msgs.push(StreamMessage::new(
                stream_id.clone(),
                seq as u64,
                StreamContent::Data(part),
            ));
        }
        msgs.push(StreamMessage::new(
            stream_id,
            msgs.len() as u64,
            StreamContent::Fin,
        ));

        Ok(msgs)
    }

    /// Authenticate a reassembled proposal before any of it is trusted:
    ///
    /// 1. the `Init` proposer must be `expected_proposer` — the proposer the
    ///    ENGINE chose for this round (from `StartedRound`), and
    /// 2. the `Fin` signature must cover `(height, round, data)` under that
    ///    proposer's public key.
    ///
    /// Returns the rejection reason on failure so the caller can log and reply
    /// `None`. This is what a bare `Data` part (the old shortcut) could never
    /// satisfy: only the proposer's key produces a matching `Fin`.
    pub(super) fn verify_proposal_parts(
        &self,
        expected_proposer: Address,
        parts: &ProposalParts,
    ) -> Result<(), String> {
        authenticate_proposal(&self.current_validator_set, expected_proposer, parts)
    }

    pub(super) fn buffer_early_proposal(&mut self, parts: ProposalParts) {
        let height = self.current_height;
        let round = self.current_round;
        let same_height = parts.height == height;
        let next_height = height.as_u64().checked_add(1) == Some(parts.height.as_u64());
        let early_round = if round == Round::Nil {
            parts.round == Round::new(0)
        } else {
            parts.round.as_i64() == round.as_i64() + 1
                || (parts.round == round && self.current_proposer.is_none())
        };
        if parts.round == Round::Nil
            || !(same_height && early_round || next_height && parts.round == Round::new(0))
        {
            return;
        }

        // A next-height signer may join during execution of the previous block.
        // Reserve only a small part of the buffer for keys we cannot check yet;
        // every entry is authenticated again with the engine's eventual set.
        let known = self
            .current_validator_set
            .get_by_address(&parts.proposer)
            .is_some();
        if known {
            if self.verify_proposal_parts(parts.proposer, &parts).is_err() {
                return;
            }
        } else if same_height && round != Round::Nil {
            return;
        }

        if self.early_proposals.iter().any(|(p, _)| {
            p.height == parts.height
                && p.round == parts.round
                && p.proposer == parts.proposer
                && p.parts == parts.parts
        }) {
            return;
        }
        let bytes = parts.parts.iter().fold(0usize, |total, part| {
            total.saturating_add(part.to_sign_bytes().len())
        });
        if !known {
            let (count, unverified_bytes) = self
                .early_proposals
                .iter()
                .filter(|(p, _)| {
                    self.current_validator_set
                        .get_by_address(&p.proposer)
                        .is_none()
                })
                .fold((0, 0usize), |(count, total), (_, bytes)| {
                    (count + 1, total + bytes)
                });
            if count >= MAX_UNVERIFIED_EARLY_PROPOSALS
                || bytes > (MAX_EARLY_PROPOSAL_BYTES / 8).saturating_sub(unverified_bytes)
            {
                return;
            }
        }
        let buffered: usize = self.early_proposals.iter().map(|(_, bytes)| bytes).sum();
        if self.early_proposals.len() < MAX_EARLY_PROPOSALS
            && bytes <= MAX_EARLY_PROPOSAL_BYTES.saturating_sub(buffered)
        {
            debug!(%height, %round, proposal_height = %parts.height, proposal_round = %parts.round,
                "Buffering early proposal");
            self.early_proposals.push((parts, bytes));
        }
    }

    pub(super) fn take_early_proposal(
        &mut self,
        height: Height,
        round: Round,
        proposer: Address,
    ) -> Option<ProposalParts> {
        let mut accepted = None;
        self.early_proposals.retain(|(parts, _)| {
            if parts.height == height
                && parts.round == round
                && accepted.is_none()
                && authenticate_proposal(&self.current_validator_set, proposer, parts).is_ok()
            {
                debug!(%height, %round, %proposer, "Replaying early proposal");
                accepted = Some(parts.clone());
            }
            // Intermediate StartedRound messages must not erase later slots.
            (parts.height, parts.round) > (height, round)
        });
        accepted
    }

    pub fn emit_state_event(&self, event: StateEvent) {
        if let Some(obs) = &self.observation {
            let _ = obs.state_tx.try_send(event);
        }
    }

    /// The latest checkpoint hash — used ONLY to populate observation
    /// `StateEvent`s, so it short-circuits when nothing is observing. Every
    /// production node runs without observation channels (they are test-only
    /// wiring), and this is called on the consensus write connection per
    /// executed block, per decided batch, and per rollback — a wasted SQL round
    /// trip each time otherwise.
    pub async fn get_checkpoint(&self, conn: &libsql::Connection) -> Option<[u8; 32]> {
        self.observation.as_ref()?;
        match get_checkpoint_latest(conn).await {
            Ok(Some(row)) => {
                if let Ok(decoded) = hex::decode(&row.hash)
                    && decoded.len() == 32
                {
                    let mut bytes = [0u8; 32];
                    bytes.copy_from_slice(&decoded);
                    return Some(bytes);
                }
                None
            }
            _ => None,
        }
    }

    pub async fn block_hash_at_height(
        &self,
        conn: &libsql::Connection,
        height: u64,
    ) -> Option<bitcoin::BlockHash> {
        match select_block_at_height(conn, height).await {
            Ok(Some(row)) => Some(row.hash),
            _ => None,
        }
    }

    pub(super) async fn get_decided_range(
        &self,
        conn: &libsql::Connection,
        start: Height,
        end: Height,
    ) -> Result<Vec<(Value, CommitCertificate<Ctx>)>> {
        let frontier = certified_history::frontier(conn).await?;
        let mut results = Vec::new();
        for height in start.as_u64().max(1)..=end.as_u64().min(frontier.authenticated_height) {
            let certified = certified_history::load(conn, height).await?;
            let certificate =
                decode_commit_certificate(proto::CommitCertificate::decode(certified.proof())?)?;
            results.push((Value::from_input(certified.input().clone())?, certificate));
        }
        Ok(results)
    }

    pub(super) async fn min_decided_height(
        &self,
        conn: &libsql::Connection,
    ) -> Result<Option<Height>> {
        let frontier = certified_history::frontier(conn).await?;
        Ok((frontier.authenticated_height > 0).then(|| Height::new(1)))
    }

    /// Validate batch-level rules. Returns a rejection reason if any rule
    /// fails — the single gate every batch passes, at both propose time
    /// (`make_value_snapshot`) and proposal-acceptance time
    /// (`validate_and_accept_proposal`).
    pub(super) async fn validate_batch(
        &self,
        conn: &libsql::Connection,
        anchor_height: u64,
        anchor_hash: bitcoin::BlockHash,
        transactions: &[bitcoin::Transaction],
        last_height: u64,
        last_hash: bitcoin::BlockHash,
    ) -> Result<Option<&'static str>> {
        if !self.pending_blocks.is_empty() {
            return Ok(Some("block is pending"));
        }
        if anchor_height != last_height {
            return Ok(Some("anchor height mismatch"));
        }
        if anchor_hash != last_hash {
            return Ok(Some("anchor hash mismatch"));
        }
        // Dependency order is a consensus rule: a tx that spends another
        // batch tx's output must follow it. Rejecting here means a child
        // (e.g. a detach) can never be decided ahead of the parent (the
        // attach) that funds its escrow — so batch execution can trust
        // the decided order without re-sorting or re-checking.
        if !batch_is_ordered(transactions) {
            return Ok(Some("transactions not in dependency order"));
        }
        let txids: Vec<String> = transactions
            .iter()
            .map(|tx| tx.compute_txid().to_string())
            .collect();
        let existing = select_existing_txids(conn, &txids)
            .await
            .context("Failed to query existing txids")?;
        if !existing.is_empty() {
            return Ok(Some("contains already-processed transactions"));
        }
        let mut seen = HashSet::new();
        if transactions
            .iter()
            .flat_map(|tx| tx.input.iter().map(|input| input.previous_output))
            .any(|outpoint| !seen.insert(outpoint))
        {
            return Ok(Some("contains duplicate Bitcoin outpoints"));
        }
        if !consumed_outpoints(conn, transactions).await?.is_empty() {
            return Ok(Some("contains already-executed Bitcoin outpoints"));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::certified_startup;
    use crate::consensus::Height;
    use crate::database::certified_history::{completion, eras};
    use crate::database::connection::new_connection;
    use crate::database::queries::select_block_at_height;
    use crate::protocol::coordinator::activation_execution::{apply, tests::fixture};
    use crate::protocol::coordinator::selection::{ApplicationPosition, select_legacy_p1};
    use anyhow::Result;
    use bitcoin::Network;

    #[tokio::test]
    async fn startup_uses_completed_successor_era_and_requires_finished_closure() -> Result<()> {
        let (directory, session, service, definition) = Box::pin(fixture()).await?;
        assert!(certified_startup(&session.conn).await.is_err());
        let block = select_block_at_height(&session.conn, 1).await?.unwrap();
        let selection = select_legacy_p1(
            &session.conn,
            Network::Regtest,
            ApplicationPosition::Migration {
                anchor_height: 1,
                anchor_hash: block.hash,
            },
        )
        .await?;
        apply(
            &service,
            &session,
            &selection,
            Network::Regtest,
            1,
            definition,
        )
        .await?;
        assert!(certified_startup(&session.conn).await.is_err());
        let closed = completion::publish(&session.conn, 1).await?;
        let expected = eras::next_context(&session.conn, &closed).await?;
        assert_ne!(expected, closed.context);
        let reopened = new_connection(directory.path(), "activation.db").await?;
        let (context, height, _) = certified_startup(&reopened).await?;
        assert_eq!(context, expected);
        assert_eq!(height, Height::new(2));
        assert_eq!(eras::genesis(&reopened).await?, closed.context);
        Ok(())
    }

    // C1: proposal-part authentication. A reassembled proposal is trusted only
    // if its Init proposer is the round's scheduled proposer AND the Fin
    // signature verifies under that proposer's key — the property a lone forged
    // Data part could never satisfy.
    mod proposal_auth {
        use super::super::{authenticate_proposal, proposal_sign_hash};
        use crate::consensus::Value;
        use crate::consensus::signing::PrivateKey;
        use crate::consensus::test_fixtures::context;
        use crate::consensus::{
            Address, Height, ProposalData, ProposalFin, ProposalInit, ProposalPart, ProposalParts,
            Validator, ValidatorSet,
        };
        use bitcoin::BlockHash;
        use bitcoin::hashes::Hash;
        use malachitebft_core_types::Round;

        fn key(seed: u8) -> PrivateKey {
            PrivateKey::from([seed; 32])
        }

        fn four_validators() -> (ValidatorSet, Vec<PrivateKey>) {
            let keys = vec![key(1), key(2), key(3), key(4)];
            let vs = ValidatorSet::new(keys.iter().map(|k| Validator::new(k.public_key(), 1)));
            (vs, keys)
        }

        fn addr(k: &PrivateKey) -> Address {
            Address::from_public_key(&k.public_key())
        }

        fn data() -> ProposalData {
            ProposalData::new(
                Value::new_batch_raw(context(), 5, BlockHash::all_zeros(), vec![]).unwrap(),
            )
        }

        fn parts(
            height: Height,
            round: Round,
            init_proposer: Address,
            signer: &PrivateKey,
            data: ProposalData,
        ) -> ProposalParts {
            let hash = proposal_sign_hash(height, round, &data);
            let signature = signer.sign(&hash);
            ProposalParts {
                height,
                round,
                proposer: init_proposer,
                parts: vec![
                    ProposalPart::Init(ProposalInit::new(height, round, Round::Nil, init_proposer)),
                    ProposalPart::Data(data),
                    ProposalPart::Fin(ProposalFin::new(signature)),
                ],
            }
        }

        #[test]
        fn accepts_the_expected_proposer_with_a_valid_signature() {
            let (vs, keys) = four_validators();
            let (height, round) = (Height::new(1), Round::new(0));
            let parts = parts(height, round, addr(&keys[0]), &keys[0], data());
            // The engine's proposer for this round is keys[0].
            assert!(authenticate_proposal(&vs, addr(&keys[0]), &parts).is_ok());
        }

        #[test]
        fn rejects_a_proposer_other_than_the_engine_selected_one() {
            let (vs, keys) = four_validators();
            let (height, round) = (Height::new(1), Round::new(0));
            // A different validator forges a fully self-consistent, self-signed
            // stream — Init.proposer and the Fin signature both keys[1] — but the
            // engine chose keys[0] for this round.
            let parts = parts(height, round, addr(&keys[1]), &keys[1], data());
            let err = authenticate_proposal(&vs, addr(&keys[0]), &parts).unwrap_err();
            assert!(err.contains("wrong proposer"), "{err}");
        }

        #[test]
        fn rejects_a_signature_from_another_key() {
            let (vs, keys) = four_validators();
            let (height, round) = (Height::new(1), Round::new(0));
            // Init claims the expected proposer (keys[0]) but the Fin is signed by
            // someone else — the squatter cannot produce the proposer's signature.
            let parts = parts(height, round, addr(&keys[0]), &keys[1], data());
            let err = authenticate_proposal(&vs, addr(&keys[0]), &parts).unwrap_err();
            assert!(err.contains("invalid proposal signature"), "{err}");
        }

        #[test]
        fn rejects_data_mutated_after_signing() {
            let (vs, keys) = four_validators();
            let (height, round) = (Height::new(1), Round::new(0));
            // Sign over the honest data, then swap the Data part for a different
            // anchor — the witness-carrying batch a malleator would substitute.
            let mut p = parts(height, round, addr(&keys[0]), &keys[0], data());
            p.parts[1] = ProposalPart::Data(ProposalData::new(
                Value::new_batch_raw(context(), 99, BlockHash::all_zeros(), vec![]).unwrap(),
            ));
            let err = authenticate_proposal(&vs, addr(&keys[0]), &p).unwrap_err();
            assert!(err.contains("invalid proposal signature"), "{err}");
        }
    }
}
