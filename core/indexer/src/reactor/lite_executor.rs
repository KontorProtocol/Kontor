use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use bitcoin::{BlockHash, Network, Transaction as BitcoinTransaction, Txid};
use futures_util::future::BoxFuture;
use indexer_types::Transaction;
use tokio::sync::{OnceCell, mpsc, oneshot};

use super::prepare_executor_startup;
use crate::database::Writer;
use crate::protocol::coordinator::selection::ExecutionSelection;
use crate::protocol::coordinator::{bootstrap, linked};
use crate::protocol::v1::execution;
use crate::reactor::executor::{Executor, TxPolicy};
use crate::reactor::mock_bitcoin::MockBitcoin;
use crate::runtime::numerics::decimal_to_string;
use crate::runtime::ownership::OwnerService;
use crate::runtime::ownership::adapter::SessionFactory;
use crate::runtime::pool::LinkedSession;
use crate::runtime::{GenesisValidator, Runtime};
use crate::test_utils::test_genesis;

pub async fn shared_session_factory() -> SessionFactory {
    static ONCE: OnceCell<SessionFactory> = OnceCell::const_new();
    ONCE.get_or_init(|| async {
        linked::session_factory(Network::Regtest, None).expect("cluster session factory")
    })
    .await
    .clone()
}

pub(super) type ValidationRequest = (Vec<Txid>, oneshot::Sender<()>);
pub(super) type ValidationProbe = mpsc::UnboundedSender<ValidationRequest>;

/// Uses the production executor with mock Bitcoin I/O and explicit test pauses.
pub struct LiteExecutor {
    data_dir: PathBuf,
    pub(super) validation_probe: Option<ValidationProbe>,
}

impl LiteExecutor {
    pub fn data_dir(&self) -> PathBuf {
        self.data_dir.clone()
    }

    pub async fn open(
        data_dir: &Path,
        db_name: &str,
        mock_bitcoin: Arc<Mutex<MockBitcoin>>,
        genesis_validators: &[GenesisValidator],
        factory: SessionFactory,
        service: &OwnerService,
    ) -> Result<(Self, LinkedSession, u64, Option<BlockHash>)> {
        let writer = Writer::new(data_dir, db_name).await?;
        let parameters = test_genesis(genesis_validators);
        let genesis = (
            decimal_to_string(parameters.sigma_min),
            parameters
                .validators
                .iter()
                .map(|v| {
                    (
                        v.x_only_pubkey.clone(),
                        decimal_to_string(v.stake),
                        v.ed25519_pubkey.clone(),
                    )
                })
                .collect(),
        );
        // Fresh and restarted nodes use the same journal checks. No synthetic
        // counter state or signer funding is inserted outside ordered execution.
        let (baseline, initialize) =
            bootstrap::prepare(&writer.connection(), Network::Regtest, 1, &genesis).await?;
        let (height, hash) = prepare_executor_startup(1, &writer).await?;
        let mut executor = factory(writer.connection().into()).await?;
        let maintenance = executor.operations.maintenance.clone();
        let pauses = mock_bitcoin.clone();
        executor.operations.maintenance = Arc::new(move |owner, selection| {
            let maintenance = maintenance.clone();
            let pauses = pauses.clone();
            Box::pin(async move {
                maintenance(owner, selection).await?;
                // Pause before the coordinator settles the owned rollback stage,
                // so shutdown must retain both the root and its SQL transaction.
                let gate = { pauses.lock().unwrap().rollback_stage_gate.clone() };
                if let Some(gate) = gate {
                    gate.wait().await;
                }
                Ok(())
            })
        });
        let session = LinkedSession::new(writer.connection(), executor);
        if initialize {
            linked::initialize(service, &session, Network::Regtest, 1, genesis).await?;
        }
        bootstrap::complete(service, &session, Network::Regtest, &baseline).await?;
        Ok((
            Self {
                data_dir: data_dir.to_path_buf(),
                validation_probe: None,
            },
            session,
            height,
            hash,
        ))
    }
}

impl Executor for LiteExecutor {
    fn validate_txs(
        &self,
        txs: Vec<BitcoinTransaction>,
        _threshold_sat_per_vb: u64,
    ) -> BoxFuture<'static, Result<Vec<(BitcoinTransaction, TxPolicy)>>> {
        let probe = self.validation_probe.clone();
        Box::pin(async move {
            if let Some(probe) = probe
                && !txs.is_empty()
            {
                let ids = txs.iter().map(BitcoinTransaction::compute_txid).collect();
                let (release, held) = oneshot::channel();
                probe
                    .send((ids, release))
                    .map_err(|_| anyhow!("validation probe dropped"))?;
                held.await?;
            }
            Ok(txs.into_iter().map(|tx| (tx, TxPolicy::Accepted)).collect())
        })
    }

    async fn execute_transaction_inner(
        &self,
        _selection: &ExecutionSelection,
        runtime: &mut Runtime,
        height: u64,
        tx_id: u64,
        tx: &Transaction,
    ) -> Result<Vec<Vec<Option<anyhow::Error>>>> {
        execution::execute_transaction(runtime, height, tx_id, tx).await
    }
}
