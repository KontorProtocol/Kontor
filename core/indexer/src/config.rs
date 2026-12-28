use std::num::NonZeroU64;
use std::path::PathBuf;

use anyhow::{Context, Error as AnyhowError, Result};
use bitcoin::Network;
use clap::Parser;
use serde::{Deserialize, Serialize};

use crate::consensus::signing::ConsensusMode;
use crate::logging;
use crate::runtime::numerics::string_to_decimal;
use crate::runtime::{GenesisParameters, GenesisValidator, MAX_UNTRUSTED_GAS_LIMIT};

pub const DEFAULT_VIEW_GAS_LIMIT: u64 = MAX_UNTRUSTED_GAS_LIMIT;

#[derive(Debug, Clone, Serialize, Deserialize, Parser)]
pub struct Config {
    #[clap(
        long,
        env = "LOG_FORMAT",
        help = "Log format (plain, json)",
        default_value = "plain"
    )]
    pub log_format: logging::Format,

    #[clap(
        long,
        env = "BITCOIN_RPC_URL",
        help = "URL of the Bitcoin RPC server (e.g., http://localhost:8332)"
    )]
    pub bitcoin_rpc_url: String,

    #[clap(
        long,
        env = "BITCOIN_RPC_USER",
        help = "User for Bitcoin RPC authentication"
    )]
    pub bitcoin_rpc_user: String,

    #[clap(
        long,
        env = "BITCOIN_RPC_PASSWORD",
        help = "Password for Bitcoin RPC authentication"
    )]
    pub bitcoin_rpc_password: String,

    #[clap(
        long,
        env = "ZMQ_ADDRESS",
        help = "ZMQ address for sequence notifications (e.g., tcp://localhost:28332)",
        default_value = "tcp://127.0.0.1:28332"
    )]
    pub zmq_address: String,

    #[clap(
        long,
        env = "API_PORT",
        help = "Port number for the API server (e.g., 8080)",
        default_value = "9333"
    )]
    pub api_port: u16,

    #[clap(long, env = "DATA_DIR", help = "Directory path for Kontor data")]
    pub data_dir: PathBuf,

    #[clap(
        long,
        env = "STARTING_BLOCK_HEIGHT",
        help = "Block height to begin parsing at (e.g. 850000)",
        default_value = "921300"
    )]
    pub starting_block_height: u64,

    #[clap(
        long,
        env = "NETWORK",
        help = "Network for Bitcoin RPC authentication",
        default_value = "bitcoin"
    )]
    pub network: bitcoin::Network,

    // --- Consensus ---
    #[clap(
        long,
        env = "CONSENSUS_MODE",
        default_value = "follower",
        help = "validator (signs votes/proposals) | follower (sync-only)"
    )]
    pub consensus_mode: ConsensusMode,

    #[clap(
        long,
        env = "BOOTSTRAP_CONSENSUS",
        conflicts_with = "join_min_height",
        help = "Start a validator at initial genesis, without existing signing history"
    )]
    #[serde(default)]
    pub bootstrap_consensus: bool,

    #[clap(
        long,
        env = "JOIN_MIN_HEIGHT",
        conflicts_with = "bootstrap_consensus",
        help = "Follow verified history through at least this Kontor consensus height before signing (not a Bitcoin height or a guarantee of the latest tip)"
    )]
    pub join_min_height: Option<NonZeroU64>,

    #[clap(
        long,
        env = "CONSENSUS_PRIVATE_KEY",
        help = "Hex-encoded Ed25519 private key for consensus participation (validator mode only)"
    )]
    pub consensus_private_key: Option<String>,

    /// Path to a file containing the hex-encoded Ed25519 private key.
    /// Standard `_FILE` convention for k8s-mounted secrets — pairs with an
    /// init container that derives the per-pod key from a master seed and
    /// writes it to a shared volume. Mutually exclusive with
    /// `--consensus-private-key`; if both are set, the daemon refuses to
    /// start so a misconfiguration can't silently pick the wrong source.
    #[clap(
        long,
        env = "CONSENSUS_PRIVATE_KEY_FILE",
        help = "Path to a file containing the hex-encoded Ed25519 private key (alternative to --consensus-private-key for k8s secret mounts)"
    )]
    pub consensus_private_key_file: Option<PathBuf>,

    #[clap(
        long,
        env = "CONSENSUS_LISTEN_ADDR",
        default_value = "/ip4/127.0.0.1/tcp/26656",
        help = "TCP multiaddr for consensus P2P (e.g. /ip4/127.0.0.1/tcp/26656)"
    )]
    pub consensus_listen_addr: String,

    #[clap(
        long,
        env = "CONSENSUS_PEERS",
        help = "Comma-separated TCP consensus peer multiaddrs ending in /p2p/<peer-id>",
        value_delimiter = ','
    )]
    pub consensus_peers: Vec<String>,

    #[clap(
        long,
        env = "GENESIS_FILE",
        help = "Path to genesis JSON file containing the initial validator set"
    )]
    pub genesis_file: PathBuf,

    /// Hard deadline for kontor's empty-batch fallback is 80% of this value
    /// (see `consensus_state::PendingProposal::hard_deadline`). Tuned to match
    /// the reactor's 500ms debounce; lower values fire empty batches too
    /// aggressively for kontor's Bitcoin-anchored mempool turnover. Override
    /// only if you know the debounce model and have a reason.
    #[clap(
        long,
        env = "CONSENSUS_PROPOSE_TIMEOUT_MS",
        default_value = "10000",
        help = "Consensus propose timeout in milliseconds"
    )]
    pub consensus_propose_timeout_ms: u64,

    // --- State pruning ---
    /// Prune finalized, superseded `contract_state` versions to bound state
    /// growth. `false` = archive node: full version history retained, no GC.
    #[clap(
        long,
        env = "PRUNE",
        default_value_t = true,
        action = clap::ArgAction::Set,
        help = "Prune finalized superseded contract_state versions to bound state growth (false = archive node)"
    )]
    pub prune: bool,

    /// Blocks below the tip to retain before a `contract_state` version becomes
    /// eligible for pruning. Floored at the retained coordinator policies' rollback
    /// depth, including the anchor predecessor. Must stay ABOVE the reactor's
    /// maximum in-flight block buffer (`MAX_PENDING_BLOCKS` + the block channel capacity) plus real
    /// reorg headroom: a rollback queued behind a full buffer is processed only
    /// after the buffered blocks are decided, so `last_height` can sprint that
    /// far past the fork before the rollback lands — the retained history is
    /// what lets that self-heal instead of tripping the deep-reorg bail.
    /// Default 288 ≈ two days of Bitcoin blocks: 160 of buffer sprint + 128 of
    /// genuine reorg headroom.
    #[clap(
        long,
        env = "PRUNE_RETAIN_BLOCKS",
        default_value = "288",
        help = "Blocks below tip to retain before pruning (default 288 ≈ 2 days of Bitcoin blocks)"
    )]
    pub prune_retain_blocks: u64,

    // --- Read serving ---
    /// Per-call gas budget for read-only `/view` queries served by this node's
    /// runtime pool, limited to `MAX_UNTRUSTED_GAS_LIMIT`. Nodes may set a lower
    /// value without affecting consensus Core calls or nested contract views.
    #[clap(
        long,
        env = "VIEW_GAS_LIMIT",
        default_value_t = DEFAULT_VIEW_GAS_LIMIT,
        help = "Per-call gas budget for read-only /view queries (default 100000; higher values are capped at 100000)"
    )]
    pub view_gas_limit: u64,
}

impl Config {
    pub fn new_na() -> Self {
        let na = "n/a".to_string();
        Self {
            log_format: logging::Format::Plain,
            network: Network::Bitcoin,
            bitcoin_rpc_url: na.clone(),
            bitcoin_rpc_user: na.clone(),
            bitcoin_rpc_password: na.clone(),
            zmq_address: na,
            api_port: 9333,
            data_dir: "will be set".into(),
            starting_block_height: 1,
            consensus_mode: ConsensusMode::Follower,
            bootstrap_consensus: false,
            join_min_height: None,
            consensus_private_key: None,
            consensus_private_key_file: None,
            consensus_listen_addr: "/ip4/127.0.0.1/tcp/26656".to_string(),
            consensus_peers: Vec::new(),
            genesis_file: PathBuf::new(),
            consensus_propose_timeout_ms: 10000,
            prune: true,
            prune_retain_blocks: 288,
            view_gas_limit: DEFAULT_VIEW_GAS_LIMIT,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisValidatorConfig {
    pub x_only_pubkey: String,
    pub stake: String,
    pub ed25519_pubkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisConfig {
    pub sigma_min: String,
    pub validators: Vec<GenesisValidatorConfig>,
}

impl GenesisConfig {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let contents = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&contents)?)
    }
}

impl TryFrom<GenesisConfig> for GenesisParameters {
    type Error = AnyhowError;

    fn try_from(config: GenesisConfig) -> Result<Self> {
        let sigma_min =
            string_to_decimal(&config.sigma_min).context("invalid genesis sigma_min")?;
        let validators = config
            .validators
            .into_iter()
            .map(|v| {
                Ok(GenesisValidator {
                    x_only_pubkey: v.x_only_pubkey,
                    stake: string_to_decimal(&v.stake)
                        .context("invalid genesis validator stake")?,
                    ed25519_pubkey: hex::decode(&v.ed25519_pubkey)
                        .context("invalid genesis ed25519 hex")?,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            sigma_min,
            validators,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::Decimal;
    use serde_json::json;

    #[test]
    fn validator_start_options_require_a_positive_unambiguous_join_floor() {
        let base = [
            "kontor",
            "--bitcoin-rpc-url",
            "http://127.0.0.1:1",
            "--bitcoin-rpc-user",
            "test",
            "--bitcoin-rpc-password",
            "test",
            "--data-dir",
            "/unused",
            "--genesis-file",
            "/unused/genesis.json",
            "--consensus-mode",
            "validator",
        ];
        let parse = |extra: &[&str]| {
            Config::try_parse_from(base.iter().copied().chain(extra.iter().copied()))
        };
        let resume = parse(&[]).unwrap();
        assert!(!resume.bootstrap_consensus && resume.join_min_height.is_none());
        assert!(
            parse(&["--bootstrap-consensus"])
                .unwrap()
                .bootstrap_consensus
        );
        assert_eq!(
            parse(&["--join-min-height", "9"])
                .unwrap()
                .join_min_height
                .unwrap()
                .get(),
            9
        );
        assert!(parse(&["--join-min-height", "0"]).is_err());
        assert!(parse(&["--join-min-height", "9", "--bootstrap-consensus"]).is_err());
    }

    #[test]
    fn genesis_requires_an_explicit_admission_floor() {
        assert!(serde_json::from_value::<GenesisConfig>(json!({"validators": []})).is_err());
        let config: GenesisConfig = serde_json::from_value(json!({
            "sigma_min": "5000000", "validators": []
        }))
        .unwrap();
        let genesis = GenesisParameters::try_from(config).unwrap();
        assert_eq!(genesis.sigma_min, Decimal::from("5000000"));
    }

    #[test]
    fn invalid_genesis_amounts_return_errors() {
        for config in [
            json!({"sigma_min": "not-a-number", "validators": []}),
            json!({"sigma_min": "1", "validators": [{
                "x_only_pubkey": "100", "ed25519_pubkey": "00", "stake": "not-a-number"
            }]}),
        ] {
            let config: GenesisConfig = serde_json::from_value(config).unwrap();
            assert!(GenesisParameters::try_from(config).is_err());
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegtestConfig {
    pub bitcoin_rpc_url: String,
    pub bitcoin_rpc_user: String,
    pub bitcoin_rpc_password: String,
}

impl Default for RegtestConfig {
    fn default() -> Self {
        Self {
            bitcoin_rpc_url: "http://127.0.0.1:18443".into(),
            bitcoin_rpc_user: "rpc".into(),
            bitcoin_rpc_password: "rpc".into(),
        }
    }
}
