use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use bitcoin::Network;
use indexer_types::{
    BlockRow, ContractAddress, Inst, InstKind, OpStatus, Payment, ResultRow, TransactionRow,
};
use sha2::{Digest, Sha256};

use super::files::FileWorkload;
use super::storage::Population as StoragePopulation;
use super::{ANCHOR_HEIGHT, GAS_LIMIT, receipts, test_provenance};
use crate::bls::taproot_derivation_path;
use crate::database::queries::{
    get_contract_id_from_address, get_contract_signer_id, insert_block, insert_transaction,
};
use crate::reg_tester::derive_taproot_keypair_from_seed;
use crate::runtime::filestorage::{address as storage_address, api as storage_api};
use crate::runtime::numerics::{add_decimal, mul_decimal};
use crate::runtime::staking::{address as staking_address, api as staking};
use crate::runtime::token::{address as token_address, api as token};
use crate::runtime::wit::Signer;
use crate::runtime::wit::kontor::built_in::context::HolderRef;
use crate::runtime::workload_telemetry::WorkloadTelemetry;
use crate::runtime::{Decimal, Runtime, TransactionContext, from_wave_expr, to_wave_expr};
use crate::test_utils::{new_mock_block_hash, new_mock_transaction, test_runtime};

fn root_receipts<'a>(rows: &'a [ResultRow], txid: &str) -> Result<Vec<&'a ResultRow>> {
    let mut roots: BTreeMap<(u32, u32), &ResultRow> = BTreeMap::new();
    let mut positions = BTreeSet::new();
    for row in rows.iter().filter(|row| row.txid.as_deref() == Some(txid)) {
        let position = (
            row.input_index.context("paid receipt missing input")?,
            row.op_index.context("paid receipt missing operation")?,
        );
        ensure!(
            positions.insert((position, row.result_index)),
            "duplicate paid receipt position"
        );
        // Nested calls finish first. The largest result index owns the paid
        // operation's total gas; adding child gas would charge it twice.
        let root = roots.entry(position).or_insert(row);
        if row.result_index > root.result_index {
            *root = row;
        }
    }
    Ok(roots.into_values().collect())
}

const BLOB_BYTES: usize = 128;

#[derive(Clone)]
struct MixedWorkload {
    counter: ContractAddress,
    failed: ContractAddress,
    proxy: ContractAddress,
    crypto: ContractAddress,
    recipient: u64,
    rounds: usize,
    files: Option<FileWorkload>,
    counter_before: u64,
    recipient_before: Decimal,
    stake_before: Decimal,
}

impl MixedWorkload {
    async fn prepare(runtime: &mut Runtime, payer: u64, rounds: usize) -> Result<Self> {
        ensure!(matches!(rounds, 5 | 50));
        ensure!(
            staking::get_stake(runtime, &HolderRef::SignerId(payer).to_string())
                .await?
                .is_none(),
            "mixed payer must start without a bond"
        );
        let core = Signer::Core(Box::new(Signer::Nobody));
        runtime
            .set_context(
                ANCHOR_HEIGHT,
                Some(TransactionContext::builder().tx_index(7).build()),
                None,
                None,
            )
            .await;
        let [counter, failed, proxy, crypto] =
            ["mixedcounter", "mixedfailed", "mixedproxy", "mixedcrypto"].map(|name| {
                ContractAddress {
                    name: name.into(),
                    height: ANCHOR_HEIGHT,
                    tx_index: 7,
                }
            });
        let counter_bytes =
            include_bytes!("../../../../../test-contracts/binaries/counter.wasm.br");
        let proxy_bytes = include_bytes!("../../../../../test-contracts/binaries/proxy.wasm.br");
        let crypto_bytes = include_bytes!("../../../../../test-contracts/binaries/crypto.wasm.br");
        for (address, bytes) in [
            (&counter, counter_bytes.as_slice()),
            (&failed, counter_bytes.as_slice()),
            (&proxy, proxy_bytes.as_slice()),
            (&crypto, crypto_bytes.as_slice()),
        ] {
            runtime
                .publish(
                    &core,
                    runtime.core_payment(),
                    &address.name,
                    bytes,
                    &test_provenance()?,
                )
                .await?;
        }
        runtime
            .execute(
                Some(&core),
                Some(runtime.core_payment()),
                &proxy,
                &format!("set-contract-address({})", to_wave_expr(counter.clone())),
            )
            .await?;
        let recipient_key = derive_taproot_keypair_from_seed(
            &[97; 64],
            &taproot_derivation_path(Network::Regtest),
        )?
        .x_only_public_key()
        .0
        .to_string();
        let recipient = runtime
            .get_or_create_identity(&recipient_key)
            .await?
            .signer_id();
        ensure!(
            token::balance(runtime, HolderRef::SignerId(recipient))
                .await?
                .unwrap_or_default()
                == Decimal::default()
        );
        Ok(Self {
            counter,
            failed,
            proxy,
            crypto,
            recipient,
            rounds,
            files: None,
            counter_before: 0,
            recipient_before: Decimal::default(),
            stake_before: Decimal::default(),
        })
    }

    fn next_step(&self) -> Result<Self> {
        let mut next = self.clone();
        next.counter_before = self
            .counter_before
            .checked_add(u64::try_from(self.rounds * 4)?)
            .context("sequence counter overflow")?;
        next.recipient_before = add_decimal(
            self.recipient_before,
            mul_decimal(
                Decimal::from("0.001"),
                Decimal::try_from(u64::try_from(self.rounds * 8)?)?,
            )?,
        )?;
        let stakes = (0..self.rounds * 20)
            .filter(|index| self.is_stake(*index))
            .count();
        next.stake_before = add_decimal(
            self.stake_before,
            mul_decimal(
                Decimal::from("0.001"),
                Decimal::try_from(u64::try_from(stakes)?)?,
            )?,
        )?;
        next.files = self
            .files
            .as_ref()
            .map(FileWorkload::next_recipe)
            .transpose()?;
        Ok(next)
    }

    async fn with_files(mut self, runtime: &mut Runtime, count: usize) -> Result<Self> {
        ensure!(count > 0 && count <= self.rounds * 2);
        self.files = Some(FileWorkload::prepare(runtime, count).await?);
        Ok(self)
    }

    fn file_index(&self, round: usize, slot: usize) -> Option<usize> {
        file_index(self.rounds, self.files.as_ref()?.len(), round, slot)
    }

    fn files(&self) -> Result<&FileWorkload> {
        self.files.as_ref().context("missing file fixtures")
    }

    async fn check_file_lifecycle(&self, runtime: &mut Runtime, rows: &[ResultRow]) -> Result<()> {
        if let Some(files) = &self.files {
            files.check(runtime, rows).await?;
        }
        Ok(())
    }

    fn instructions(&self) -> Vec<Inst> {
        let mut result = Vec::new();
        for round in 0..self.rounds {
            for slot in 0..20 {
                let (contract, expr) = match slot {
                    0..=7 => (
                        token_address(),
                        token::wave::transfer_call_expr(
                            HolderRef::SignerId(self.recipient),
                            Decimal::from("0.001"),
                        ),
                    ),
                    8 => (self.counter.clone(), "increment()".into()),
                    9 => (self.counter.clone(), format!("fill-blob({BLOB_BYTES})")),
                    10 => (self.counter.clone(), "get-blob()".into()),
                    11..=12 => (
                        self.failed.clone(),
                        "set-blob-then-fail(\"must roll back\")".into(),
                    ),
                    13..=15 => (self.proxy.clone(), "increment()".into()),
                    16..=17 if self.file_index(round, slot).is_some() => (
                        storage_address(),
                        self.files
                            .as_ref()
                            .expect("file workload")
                            .call(self.file_index(round, slot).expect("file index")),
                    ),
                    16..=17 => (
                        staking_address(),
                        staking::wave::add_stake_call_expr(Decimal::from("0.001")),
                    ),
                    18..=19 => (
                        self.crypto.clone(),
                        format!("set-hash(\"round-{round}-slot-{slot}\")"),
                    ),
                    _ => unreachable!(),
                };
                result.push(Inst {
                    gas_limit: GAS_LIMIT,
                    kind: InstKind::Call { contract, expr },
                });
            }
        }
        result
    }

    fn is_stake(&self, index: usize) -> bool {
        matches!(index % 20, 16..=17) && self.file_index(index / 20, index % 20).is_none()
    }

    fn check_return(
        &self,
        root: &ResultRow,
        index: usize,
        signer: u64,
        expected_stake: &mut Decimal,
    ) -> Result<()> {
        let slot = index % 20;
        let round = index / 20;
        let file_index = self.file_index(round, slot);
        let value = root
            .value
            .as_deref()
            .context("mixed root omitted return value")?;
        match slot {
            0..=7 => {
                ensure!(root.contract == token_address().to_string() && root.func == "transfer");
                let transfer = token::wave::transfer_parse_return_expr(value)?;
                ensure!(
                    transfer.src == HolderRef::SignerId(signer)
                        && transfer.dst == HolderRef::SignerId(self.recipient)
                        && transfer.amt == Decimal::from("0.001")
                );
            }
            8..=10 => {
                ensure!(root.contract == self.counter.to_string());
                ensure!(root.func == ["increment", "fill-blob", "get-blob"][slot - 8]);
                ensure!(
                    value
                        == if slot == 10 {
                            to_wave_expr("a".repeat(BLOB_BYTES))
                        } else {
                            String::new()
                        }
                );
            }
            11..=12 => {
                ensure!(
                    root.contract == self.failed.to_string() && root.func == "set-blob-then-fail"
                );
                ensure!(value == "err(message(\"deliberate failure after write\"))");
            }
            13..=15 => ensure!(
                root.contract == self.proxy.to_string()
                    && root.func == "fallback"
                    && value.is_empty()
            ),
            16..=17 if file_index.is_some() => {
                ensure!(
                    root.contract == storage_address().to_string()
                        && root.func == "create-agreement"
                );
                self.files
                    .as_ref()
                    .context("missing file workload")?
                    .check_receipt(file_index.context("missing file index")?, value)?;
            }
            16..=17 => {
                ensure!(root.contract == staking_address().to_string() && root.func == "add-stake");
                *expected_stake = add_decimal(*expected_stake, Decimal::from("0.001"))?;
                let stake = staking::wave::add_stake_parse_return_expr(value)?;
                ensure!(stake.stake == *expected_stake && stake.pending.is_none());
            }
            18..=19 => {
                ensure!(root.contract == self.crypto.to_string() && root.func == "set-hash");
                let expected =
                    Sha256::digest(format!("round-{round}-slot-{slot}").as_bytes()).to_vec();
                ensure!(from_wave_expr::<Vec<u8>>(value) == expected);
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    async fn check(
        &self,
        runtime: &mut Runtime,
        all: &[&ResultRow],
        roots: &[&ResultRow],
        signer: u64,
        height: u64,
    ) -> Result<()> {
        ensure!(roots.len() == self.rounds * 20 && all.len() == self.rounds * 25);
        let conn = runtime.get_storage_conn();
        let staking_id = get_contract_id_from_address(&conn, &staking_address())
            .await?
            .context("missing staking contract")?;
        let staking_signer = get_contract_signer_id(&conn, staking_id)
            .await?
            .context("missing staking signer")?;
        let mut expected_stake = self.stake_before;
        for (index, root) in roots.iter().enumerate() {
            let tx_index = u32::try_from(index / 2)?;
            let op_index = u32::try_from(index % 2)?;
            let slot = index % 20;
            let round = index / 20;
            let file_index = self.file_index(round, slot);
            let nested = matches!(slot, 13..=17);
            ensure!(
                root.height == height
                    && root.tx_index == Some(tx_index)
                    && root.input_index == Some(0)
                    && root.op_index == Some(op_index)
                    && root.result_index == u32::from(nested)
                    && root.signer_id == signer
                    && root.payer_signer_id == Some(signer)
                    && root.gas > 0
                    && root.gas <= GAS_LIMIT,
                "mixed receipt execution position changed"
            );
            ensure!(
                root.status
                    == if matches!(slot, 11..=12) {
                        OpStatus::ContractErr
                    } else {
                        OpStatus::Ok
                    }
            );
            self.check_return(root, index, signer, &mut expected_stake)?;
            if nested {
                let children: Vec<_> = all
                    .iter()
                    .filter(|row| {
                        row.txid == root.txid
                            && row.input_index == root.input_index
                            && row.op_index == root.op_index
                            && row.result_index == 0
                    })
                    .collect();
                ensure!(children.len() == 1);
                let child = children[0];
                ensure!(
                    child.status == OpStatus::Ok
                        && child.signer_id == signer
                        && child.payer_signer_id.is_none()
                        && child.height == root.height
                        && child.tx_index == root.tx_index
                        && child.input_index == root.input_index
                        && child.gas > 0
                        && child.gas <= root.gas
                );
                ensure!(
                    child.contract
                        == if slot <= 15 {
                            self.counter.to_string()
                        } else {
                            token_address().to_string()
                        }
                );
                let value = child
                    .value
                    .as_deref()
                    .context("missing nested return value")?;
                if slot <= 15 {
                    ensure!(child.func == "increment" && value.is_empty());
                } else if let Some(file) = file_index {
                    ensure!(child.func == "burn");
                    let burn = token::wave::burn_parse_return_expr(value)?;
                    ensure!(
                        burn.src == HolderRef::SignerId(signer)
                            && burn.amt == self.files()?.burn(file)
                    );
                } else {
                    ensure!(child.func == "transfer");
                    let transfer = token::wave::transfer_parse_return_expr(value)?;
                    ensure!(
                        transfer.src == HolderRef::SignerId(signer)
                            && transfer.dst == HolderRef::SignerId(staking_signer)
                            && transfer.amt == Decimal::from("0.001")
                    );
                }
            }
        }
        ensure!(
            from_wave_expr::<u64>(&runtime.execute_system_view(&self.counter, "get()").await?)
                == self
                    .counter_before
                    .checked_add(u64::try_from(
                        (0..self.rounds * 20)
                            .filter(|index| matches!(index % 20, 8 | 13..=15))
                            .count()
                    )?)
                    .context("counter overflow")?
        );
        ensure!(
            from_wave_expr::<String>(
                &runtime
                    .execute_system_view(&self.counter, "get-blob()")
                    .await?
            ) == "a".repeat(BLOB_BYTES)
        );
        ensure!(
            from_wave_expr::<String>(
                &runtime
                    .execute_system_view(&self.failed, "get-blob()")
                    .await?
            )
            .is_empty()
        );

        ensure!(
            from_wave_expr::<Option<Vec<u8>>>(
                &runtime
                    .execute_system_view(&self.crypto, "get-hash()")
                    .await?
            ) == Some(
                Sha256::digest(format!("round-{}-slot-19", self.rounds - 1).as_bytes()).to_vec()
            )
        );
        ensure!(
            token::balance(runtime, HolderRef::SignerId(self.recipient)).await?
                == Some(add_decimal(
                    self.recipient_before,
                    mul_decimal(
                        Decimal::from("0.001"),
                        Decimal::try_from(u64::try_from(
                            (0..self.rounds * 20)
                                .filter(|index| index % 20 <= 7)
                                .count()
                        )?)?
                    )?
                )?)
        );
        let stake = staking::get_stake(runtime, &HolderRef::SignerId(signer).to_string())
            .await?
            .context("missing mixed signer bond")?;
        ensure!(stake.stake == expected_stake && stake.pending.is_none());
        Ok(())
    }
}

fn file_index(rounds: usize, count: usize, round: usize, slot: usize) -> Option<usize> {
    let doubled_rounds = count.saturating_sub(rounds);
    // Descriptors must follow execution order, since creation assigns the
    // next ledger index and that index affects the collateral calculation.
    let index = match slot {
        16 if round < doubled_rounds => round * 2,
        17 => round + (round + 1).min(doubled_rounds),
        _ => return None,
    };
    (index < count).then_some(index)
}

#[test]
fn workload_file_allocation_preserves_ledger_order() {
    for rounds in [5, 50] {
        for count in 0..=rounds * 2 {
            let actual: Vec<_> = (0..rounds)
                .flat_map(|round| {
                    (0..20).filter_map(move |slot| file_index(rounds, count, round, slot))
                })
                .collect();
            assert_eq!(
                actual,
                (0..count).collect::<Vec<_>>(),
                "{rounds} rounds, {count} files"
            );
            let stakes = (0..rounds)
                .flat_map(|round| (16..=17).map(move |slot| (round, slot)))
                .filter(|(round, slot)| file_index(rounds, count, *round, *slot).is_none())
                .count();
            assert_eq!(stakes + actual.len(), rounds * 2);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real paid runtime calls with synthetic transaction rows; cumulative oracle diagnostic only"]
async fn workload_sequence_mixed_carries_paid_state() -> Result<()> {
    let (mut runtime, _directory, _name) = test_runtime().await?;
    let conn = runtime.get_storage_conn();
    insert_block(
        &conn,
        BlockRow::builder()
            .height(101)
            .hash(new_mock_block_hash(101))
            .build(),
    )
    .await?;
    runtime.set_context(101, None, None, None).await;
    let core = Signer::Core(Box::new(Signer::Nobody));
    let public_key =
        derive_taproot_keypair_from_seed(&[93; 64], &taproot_derivation_path(Network::Regtest))?
            .x_only_public_key()
            .0
            .to_string();
    let signer = Signer::Id(runtime.get_or_create_identity(&public_key).await?);
    let payer = signer.signer_id().context("missing mixed payer")?;
    token::issue_to(
        &mut runtime,
        &core,
        HolderRef::SignerId(payer),
        Decimal::from("100"),
    )
    .await??;
    StoragePopulation::prepare(&mut runtime, 2, 3, [81; 32]).await?;
    let first = MixedWorkload::prepare(&mut runtime, payer, 5)
        .await?
        .with_files(&mut runtime, 5)
        .await?;
    let second = first.next_step()?;
    let telemetry = Arc::new(WorkloadTelemetry::default());
    runtime.workload_telemetry = Some(telemetry.clone());
    for (ordinal, workload) in [&first, &second].into_iter().enumerate() {
        let height = 102 + u64::try_from(ordinal)?;
        insert_block(
            &conn,
            BlockRow::builder()
                .height(height)
                .hash(new_mock_block_hash(u32::try_from(height)?))
                .build(),
        )
        .await?;
        telemetry.begin_window();
        let mut txids = Vec::new();
        for (index, pair) in workload
            .instructions()
            .as_chunks::<2>()
            .0
            .iter()
            .enumerate()
        {
            let txid = new_mock_transaction(u32::try_from(1000 + ordinal * 50 + index)?).txid;
            let tx_index = u32::try_from(index)?;
            let tx_id = insert_transaction(
                &conn,
                TransactionRow::builder()
                    .height(height)
                    .confirmed_height(height)
                    .tx_index(tx_index)
                    .txid(txid.to_string())
                    .build(),
            )
            .await?;
            txids.push(txid.to_string());
            for (op_index, instruction) in pair.iter().enumerate() {
                runtime
                    .set_context(
                        height,
                        Some(TransactionContext {
                            tx_id: Some(tx_id),
                            tx_index,
                            input_index: 0,
                            op_index: u32::try_from(op_index)?,
                            txid,
                        }),
                        None,
                        None,
                    )
                    .await;
                let InstKind::Call { contract, expr } = &instruction.kind else {
                    unreachable!()
                };
                let result = runtime
                    .execute(
                        Some(&signer),
                        Some(Payment {
                            signer_id: payer,
                            gas_limit: instruction.gas_limit,
                        }),
                        contract,
                        expr,
                    )
                    .await?;
                if matches!((index * 2 + op_index) % 20, 11..=12) {
                    ensure!(result == "err(message(\"deliberate failure after write\"))");
                }
            }
        }
        let stores = telemetry.snapshot();
        ensure!(
            stores.live_roots == 0 && stores.live_stores == 0,
            "paid calls retained invocation stores"
        );
        runtime.set_context(height, None, None, None).await;
        storage_api::record_block_root(&mut runtime, &core).await??;
        let rows = receipts(&conn, height).await?;
        let all = rows
            .iter()
            .filter(|row| row.txid.as_ref().is_some_and(|txid| txids.contains(txid)))
            .collect::<Vec<_>>();
        let mut roots = Vec::new();
        for txid in &txids {
            roots.extend(root_receipts(&rows, txid)?);
        }
        workload
            .check(&mut runtime, &all, &roots, payer, height)
            .await?;
        workload.check_file_lifecycle(&mut runtime, &rows).await?;
        if ordinal == 1 {
            for field in ["counter", "recipient", "stake"] {
                let mut stale = workload.clone();
                match field {
                    "counter" => stale.counter_before = 0,
                    "recipient" => stale.recipient_before = Decimal::default(),
                    "stake" => stale.stake_before = Decimal::default(),
                    _ => unreachable!(),
                }
                ensure!(
                    stale
                        .check(&mut runtime, &all, &roots, payer, height)
                        .await
                        .is_err(),
                    "reset {field} baseline accepted cumulative state"
                );
            }
        }
    }
    Ok(())
}
