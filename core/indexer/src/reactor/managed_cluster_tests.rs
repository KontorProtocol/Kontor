use std::num::NonZeroU64;
use std::time::Duration;

use anyhow::{Context, Error, Result, bail, ensure};
use bitcoin::Network;
use tokio::time::{sleep, timeout};

use super::{ClusterBackend, ReactorCluster};
use crate::database::certified_history::{self, completion};
use crate::protocol::coordinator::certified_input::CommandKind;
use crate::protocol::coordinator::durable_signer::{GenerationOwner, SignerRecovery};
use crate::reactor::consensus_state::ConsensusState;
use crate::reactor::engine::{EngineConfig, NodeCoordinator, ValidatorStart};
use crate::reactor::execution::ExecutionContext;
use crate::reactor::lite_executor::LiteExecutor;
use crate::reactor::mempool_fee_index::MempoolFeeIndex;
use crate::reactor::start_linked_consensus;
use crate::reactor::status::EngineAuthority;

// Include time for localhost peers to reconnect under production discovery throttling.
const PROGRESS: Duration = Duration::from_secs(120);

pub(super) async fn start(
    coordinator: &NodeCoordinator,
    config: &EngineConfig,
    execution: &ExecutionContext<LiteExecutor>,
) -> Result<ConsensusState> {
    let mut state = start_linked_consensus(
        config.clone(),
        Some(coordinator),
        &execution.session,
        &execution.owner_service,
        Network::Regtest,
        None,
        None,
        execution.last_height,
        MempoolFeeIndex::new(None),
    )
    .await?;
    let expected = match config.validator_start {
        ValidatorStart::Join { .. } => EngineAuthority::Follower,
        _ => EngineAuthority::Validator,
    };
    let actual = state.engine.authority();
    if actual != expected {
        ensure!(
            state.engine.stop(Duration::from_secs(10)).await?,
            "unexpected engine did not stop"
        );
        bail!("expected {expected:?} at startup, got {actual:?}");
    }
    Ok(state)
}

async fn completed_block(cluster: &mut ReactorCluster, height: u64) -> Result<u64> {
    let result = cluster.wait_for_block(height, PROGRESS).await;
    ReactorCluster::assert_checkpoints_match(&result, height, 3);

    // The reactor emits BlockProcessed before publishing the closure. Use each
    // node's completed history to establish the restart or promotion boundary.
    let mut target = None;
    for (i, conn) in cluster.conns.iter().enumerate() {
        let Some(conn) = conn else { continue };
        let decided = timeout(PROGRESS, async {
            let mut next = 1;
            loop {
                let closed = certified_history::frontier(conn).await?.closed_height;
                while next <= closed {
                    let decision = certified_history::load(conn, next).await?;
                    let (anchor, _, kind) = decision.decision().descriptor.command.position();
                    if kind == CommandKind::Block && anchor == height {
                        return Ok::<_, Error>(next);
                    }
                    next += 1;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .with_context(|| format!("node {i} did not close block {height}"))??;
        assert_eq!(*target.get_or_insert(decided), decided);
    }
    target.context("no live nodes")
}

async fn assert_recovered_validator(
    cluster: &mut ReactorCluster,
    node: usize,
    decided: u64,
) -> Result<()> {
    cluster.stop_all(false).await?;
    cluster.assert_no_reactor_errors();
    let source = cluster.node_conn(0);
    let recovered = cluster.node_conn(node);
    for height in 1..=decided {
        let original = certified_history::load(source, height).await?;
        let replayed = certified_history::load(recovered, height).await?;
        assert_eq!(original.decision().id()?, replayed.decision().id()?);
        assert_eq!(original.input(), replayed.input());
        assert_eq!(
            completion::completed(source, height).await?.id()?,
            completion::completed(recovered, height).await?.id()?,
        );
    }

    // Reopening the directory requires the reactor to have released its exclusive
    // ownership. The retained journal distinguishes a voting validator from a follower.
    let dir = cluster.node_dirs[node].0.path();
    let context = certified_history::frontier(recovered)
        .await?
        .context
        .context("missing context")?;
    let owner = GenerationOwner::open(&dir.join("consensus-authority"), context.chain)?;
    let key = *cluster.private_keys[node].public_key().as_bytes();
    let SignerRecovery::Retained(state) = owner.inspect_signer_recovery(key)? else {
        bail!("node {node} has no signing history");
    };
    let auth = state
        .latest_authorization
        .context("missing height authorization")?;
    assert_eq!(auth.generation, 2);
    assert!(auth.member && auth.height >= decided);
    assert!(
        state
            .highest_signed_height
            .is_some_and(|height| height >= decided)
    );
    assert_eq!(
        auth.completed_closure,
        completion::completed(recovered, auth.height - 1)
            .await?
            .id()?
    );
    assert!(dir.join("consensus-validator.wal").exists());
    Ok(())
}

#[tokio::test]
async fn managed_validators_resume_and_certify_after_restart() -> Result<()> {
    let mut cluster =
        ReactorCluster::start_cluster(3, 3, ClusterBackend::Managed, None, None).await?;
    cluster.mine_empty_and_send();
    cluster.wait_for_block(1, PROGRESS).await;
    cluster.order_snapshot_batch(&mut Vec::new(), 2).await;
    cluster.mine_and_send(&[]);
    let before = completed_block(&mut cluster, 2).await?;
    cluster.restart_node(1).await?;
    assert_eq!(cluster.counter_value(1).await?, "2");

    // All three votes are needed, so replaying the old tip alone cannot pass.
    cluster.mine_empty_and_send();
    let after = completed_block(&mut cluster, 3).await?;
    assert!(after > before);
    assert_recovered_validator(&mut cluster, 1, after).await
}

#[tokio::test]
async fn managed_late_joiner_promotes_and_restores_quorum() -> Result<()> {
    let mut cluster =
        ReactorCluster::start_cluster(4, 3, ClusterBackend::Managed, None, None).await?;
    cluster.mine_empty_and_send();
    cluster.wait_for_block(1, PROGRESS).await;
    cluster.mine_empty_and_send();
    let before = completed_block(&mut cluster, 2).await?;

    // Two of four cannot certify another block without the joining member.
    cluster.stop_node(2).await;
    // This member was in the genesis committee but has never run a signer.
    let node = cluster
        .add_node_with(ValidatorStart::Join {
            minimum_closed_height: NonZeroU64::new(before).context("missing join floor")?,
        })
        .await?;
    let events = cluster.mock_bitcoin().get_all_block_events();
    for event in events {
        cluster.block_txs[node].try_send(event)?;
    }
    cluster.mine_empty_and_send();
    let after = completed_block(&mut cluster, 3).await?;
    assert!(after > before);
    assert_recovered_validator(&mut cluster, node, after).await?;
    assert!(
        cluster.node_dirs[node]
            .0
            .path()
            .join("consensus-catchup.wal")
            .exists()
    );
    Ok(())
}
