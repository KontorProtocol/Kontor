use std::collections::BTreeMap;

use anyhow::Result;
use num::BigInt;

use super::settlement_tests::{StorageFixture, at_height, pending_floor};
use super::{address, api};
use crate::database::queries::{get_contract_id_from_address, get_contract_signer_id};
use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::numerics::{add_decimal, mul_decimal, sub_decimal};
use crate::runtime::staking::api as staking;
use crate::runtime::token::api as token;
use crate::runtime::wit::Signer;
use crate::runtime::wit::kontor::built_in::context::HolderRef;
use crate::runtime::{Decimal, Error, Runtime, Storage};
use crate::test_utils::{make_descriptor, test_runtime, valid_seed_field};

fn core() -> Signer {
    Signer::Core(Box::new(Signer::Nobody))
}

fn atoms(value: Decimal) -> BigInt {
    let mut result = BigInt::from(value.r3);
    for limb in [value.r2, value.r1, value.r0] {
        result = (result << 64) + limb;
    }
    result
}

fn scale() -> BigInt {
    BigInt::from(10u64).pow(36)
}

#[derive(Clone, Default)]
struct Oracle {
    earned: BTreeMap<u64, BigInt>,
    paid: BTreeMap<u64, BigInt>,
    funded: BigInt,
}

impl Oracle {
    async fn accrue(&mut self, runtime: &mut Runtime) -> Result<Decimal> {
        let mut groups = Vec::new();
        for file in api::get_all_active_agreements(runtime).await? {
            let members: Vec<_> = api::get_agreement_nodes(runtime, &file.agreement_id)
                .await?
                .into_iter()
                .filter(|node| node.active)
                .collect();
            let count = members.len();
            let earning = members.into_iter().map(|member| member.node_id).collect();
            groups.push((file.storage_weight, count, earning));
        }
        self.accrue_for(runtime, &groups).await
    }

    async fn accrue_for(
        &mut self,
        runtime: &mut Runtime,
        groups: &[(Decimal, usize, Vec<u64>)],
    ) -> Result<Decimal> {
        let emission = token::mint_emission(runtime, &core(), false).await??;
        let weight_scale = BigInt::from(10u64).pow(18);
        let mut omega = BigInt::from(1000) * &weight_scale;
        for (weight, _, _) in groups {
            omega += atoms(*weight);
        }
        let step = atoms(emission.storage_unminted) * scale() / (omega * &weight_scale);
        for (weight, count, earning) in groups {
            if *count > 0 {
                let share = atoms(*weight) * &weight_scale / *count;
                for node in earning {
                    *self.earned.entry(*node).or_default() += &step * &share;
                }
            }
        }
        let liability: BigInt = self.earned.values().sum();
        let funded = (liability + scale() - 1) / scale();
        let expected = &funded - &self.funded;
        let supply = token::total_supply(runtime).await?;
        let actual = api::accrue_storage_rewards(runtime, &core()).await??;
        assert_eq!(
            atoms(actual),
            expected,
            "funding must follow eligible liabilities"
        );
        assert_eq!(
            token::total_supply(runtime).await?,
            add_decimal(supply, actual)?
        );
        assert!(actual <= emission.storage_unminted);
        self.funded = funded;
        self.check(runtime).await?;
        Ok(actual)
    }

    async fn check(&self, runtime: &mut Runtime) -> Result<()> {
        for (node, earned) in &self.earned {
            let paid = self.paid.get(node).cloned().unwrap_or_default();
            assert_eq!(
                atoms(api::reward_balance(runtime, *node).await??),
                earned / scale() - paid,
                "host {node}"
            );
        }
        let conn = runtime.get_storage_conn();
        let id = get_contract_id_from_address(&conn, &address())
            .await?
            .unwrap();
        let holder = get_contract_signer_id(&conn, id).await?.unwrap();
        let escrow = token::balance(runtime, HolderRef::SignerId(holder))
            .await?
            .unwrap_or_default();
        let paid: BigInt = self.paid.values().sum();
        assert_eq!(atoms(escrow), &self.funded - paid);
        assert_eq!(
            token::balance(runtime, HolderRef::StoragePool)
                .await?
                .unwrap_or_default(),
            Decimal::default()
        );
        Ok(())
    }

    async fn claim(&mut self, runtime: &mut Runtime, node: u64, signer: &Signer) -> Result<()> {
        let before = token::balance(runtime, HolderRef::from(signer))
            .await?
            .unwrap_or_default();
        let supply = token::total_supply(runtime).await?;
        let burner = token::balance(runtime, HolderRef::Burner)
            .await?
            .unwrap_or_default();
        let bond = staking::get_stake(runtime, &node.to_string()).await?;
        let expected = self.earned.get(&node).cloned().unwrap_or_default() / scale()
            - self.paid.get(&node).cloned().unwrap_or_default();
        let amount = api::claim_rewards(runtime, signer).await??;
        assert_eq!(atoms(amount), expected);
        *self.paid.entry(node).or_default() += atoms(amount);
        let fees = sub_decimal(
            token::balance(runtime, HolderRef::Burner)
                .await?
                .unwrap_or_default(),
            burner,
        )?;
        assert_eq!(
            token::total_supply(runtime).await?,
            sub_decimal(supply, fees)?
        );
        assert_eq!(
            token::balance(runtime, HolderRef::from(signer))
                .await?
                .unwrap(),
            sub_decimal(add_decimal(before, amount)?, fees)?
        );
        assert_eq!(staking::get_stake(runtime, &node.to_string()).await?, bond);
        assert_eq!(
            api::claim_rewards(runtime, signer).await??,
            Decimal::default()
        );
        self.check(runtime).await
    }
}

#[tokio::test]
async fn an_old_enrollments_miss_preserves_the_new_enrollments_rewards() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 2, &keys).await?;
    let mut groups = Vec::new();
    for (_, signer) in &fixture.hosts {
        staking::add_stake(&mut runtime, signer, Decimal::from("1000")).await??;
    }
    for (i, file) in fixture.agreements.iter().enumerate() {
        let members = &fixture.hosts[..4 - i];
        for (_, signer) in members {
            api::join_agreement(&mut runtime, signer, file).await??;
        }
        let weight = api::get_agreement(&mut runtime, file)
            .await?
            .unwrap()
            .storage_weight;
        groups.push((
            weight,
            members.len(),
            members.iter().map(|(id, _)| *id).collect(),
        ));
    }
    let mut oracle = Oracle::default();
    fixture.challenge(&mut runtime, 0, 0).await?;
    at_height(&mut runtime, 2015).await?;
    oracle.accrue_for(&mut runtime, &groups).await?;
    let (host, signer) = &fixture.hosts[0];
    let file = &fixture.agreements[0];
    at_height(&mut runtime, 2016).await?;
    api::leave_agreement(&mut runtime, signer, file).await??;
    api::join_agreement(&mut runtime, signer, file).await??;
    oracle.accrue_for(&mut runtime, &groups).await?;
    assert_eq!(
        api::expire_challenges(&mut runtime, &core(), 2016).await?,
        1
    );
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core()).await??,
        1
    );
    assert!(api::is_node_in_agreement(&mut runtime, file, *host).await?);
    at_height(&mut runtime, 2017).await?;
    oracle.accrue_for(&mut runtime, &groups).await?;
    oracle.claim(&mut runtime, *host, signer).await?;
    Ok(())
}

#[tokio::test]
async fn all_missed_enrollments_stop_earning_after_the_deadline() -> Result<()> {
    check_simultaneous_misses(false).await
}

#[tokio::test]
async fn a_last_replica_miss_reduces_actual_emission_funding() -> Result<()> {
    check_simultaneous_misses(true).await
}

async fn check_simultaneous_misses(last_replica: bool) -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
    let due_files = 129;
    let fixture = StorageFixture::new(&mut runtime, due_files + 1, &keys).await?;
    let reserved = fixture
        .requirements
        .iter()
        .copied()
        .try_fold(Decimal::default(), add_decimal)?;
    let bond = mul_decimal(reserved, Decimal::from("31"))?;
    token::issue_to(
        &mut runtime,
        &core(),
        HolderRef::from(&fixture.hosts[0].1),
        bond,
    )
    .await??;
    for (i, (_, signer)) in fixture.hosts.iter().enumerate() {
        staking::add_stake(
            &mut runtime,
            signer,
            if i == 0 {
                bond
            } else {
                pending_floor(reserved)?
            },
        )
        .await??;
        for file in &fixture.agreements {
            api::join_agreement(&mut runtime, signer, file).await??;
        }
    }

    let mut issue_height = 0;
    if last_replica {
        // An active file can reach one host through compulsory removals even
        // though a voluntary exit below minimum replication is forbidden.
        for (peer, signer) in &fixture.hosts[1..] {
            for file in &fixture.agreements[..due_files] {
                api::create_challenge_for_agreement(
                    &mut runtime,
                    signer,
                    file,
                    *peer,
                    issue_height,
                    valid_seed_field(1).bytes.to_vec(),
                )
                .await??;
            }
            issue_height += 2016;
            at_height(&mut runtime, issue_height).await?;
            assert_eq!(
                api::expire_challenges(&mut runtime, &core(), issue_height).await?,
                due_files as u64
            );
            api::settle_expired_challenges(&mut runtime, &core()).await??;
            assert!(!api::has_storage_obligations(&mut runtime, *peer).await?);
        }
    }
    let deadline = issue_height + 2016;
    let mut hosts: Vec<_> = fixture.hosts.iter().map(|(id, _)| *id).collect();
    if last_replica {
        hosts.truncate(1);
    }
    let mut groups = Vec::new();
    for (i, file) in fixture.agreements.iter().enumerate() {
        let weight = api::get_agreement(&mut runtime, file)
            .await?
            .unwrap()
            .storage_weight;
        groups.push((weight, hosts.len(), hosts.clone()));
        if i < due_files {
            fixture.challenge(&mut runtime, i, issue_height).await?;
        }
    }

    let mut oracle = Oracle::default();
    at_height(&mut runtime, deadline).await?;
    oracle.accrue_for(&mut runtime, &groups).await?;
    assert_eq!(
        api::expire_challenges(&mut runtime, &core(), deadline).await?,
        due_files as u64
    );
    assert!(api::get_active_challenges(&mut runtime).await?.is_empty());
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core()).await??,
        due_files as u64
    );
    let bond_after = staking::get_stake(&mut runtime, &hosts[0].to_string())
        .await?
        .unwrap()
        .stake;
    assert!(bond_after >= reserved);

    // Only the unchallenged file still pays the original host.
    for (_, count, earning) in &mut groups[..due_files] {
        *count -= 1;
        earning.remove(0);
    }
    at_height(&mut runtime, deadline + 1).await?;
    oracle.accrue_for(&mut runtime, &groups).await?;
    for file in &fixture.agreements[..due_files] {
        assert!(!api::is_node_in_agreement(&mut runtime, file, hosts[0]).await?);
    }
    assert!(
        api::is_node_in_agreement(&mut runtime, &fixture.agreements[due_files], hosts[0]).await?
    );
    for (i, host) in hosts.iter().take(2).enumerate() {
        oracle
            .claim(&mut runtime, *host, &fixture.hosts[i].1)
            .await?;
    }
    assert_eq!(
        api::expire_challenges(&mut runtime, &core(), deadline + 1).await?,
        0
    );
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core()).await??,
        0
    );
    at_height(&mut runtime, deadline + 2).await?;
    oracle.accrue_for(&mut runtime, &groups).await?;
    for (i, host) in hosts.iter().enumerate() {
        oracle
            .claim(&mut runtime, *host, &fixture.hosts[i].1)
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn storage_rewards_match_eager_accounting_through_membership_changes_and_replay() -> Result<()>
{
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..5).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 2, &keys).await?;
    for (_, signer) in &fixture.hosts {
        staking::add_stake(&mut runtime, signer, Decimal::from("1000")).await??;
    }
    let mut expected_end = None;
    for _ in 0..2 {
        runtime.storage.savepoint().await?;
        let mut oracle = Oracle::default();
        at_height(&mut runtime, 2).await?;
        for (_, signer) in &fixture.hosts[..2] {
            api::join_agreement(&mut runtime, signer, &fixture.agreements[0]).await??;
        }
        assert_eq!(oracle.accrue(&mut runtime).await?, Decimal::default());
        api::join_agreement(&mut runtime, &fixture.hosts[2].1, &fixture.agreements[0]).await??;
        for height in 3..=10 {
            at_height(&mut runtime, height).await?;
            match height {
                4 => {
                    api::join_agreement(&mut runtime, &fixture.hosts[3].1, &fixture.agreements[0])
                        .await??;
                    for (_, signer) in &fixture.hosts[1..4] {
                        api::join_agreement(&mut runtime, signer, &fixture.agreements[1]).await??;
                    }
                }
                5 => {
                    api::leave_agreement(&mut runtime, &fixture.hosts[0].1, &fixture.agreements[0])
                        .await??;
                }
                6 => {
                    api::join_agreement(&mut runtime, &fixture.hosts[0].1, &fixture.agreements[0])
                        .await??;
                }
                7 => {
                    api::leave_agreement(&mut runtime, &fixture.hosts[0].1, &fixture.agreements[0])
                        .await??;
                    assert_eq!(
                        api::leave_agreement(
                            &mut runtime,
                            &fixture.hosts[1].1,
                            &fixture.agreements[1]
                        )
                        .await?,
                        Err(Error::Message(
                            "departure would violate minimum replication".into()
                        ))
                    );
                }
                9 => {
                    api::join_agreement(&mut runtime, &fixture.hosts[4].1, &fixture.agreements[0])
                        .await??;
                }
                _ => {}
            }
            let amount = oracle.accrue(&mut runtime).await?;
            if height == 7 || height == 8 {
                assert!(amount > Decimal::default());
            }
            let (node, signer) = &fixture.hosts[(height % 5) as usize];
            oracle.claim(&mut runtime, *node, signer).await?;
        }
        for (node, signer) in &fixture.hosts {
            oracle.claim(&mut runtime, *node, signer).await?;
        }
        let supply = token::total_supply(&mut runtime).await?;
        if let Some(previous) = expected_end {
            assert_eq!(supply, previous);
        }
        expected_end = Some(supply);
        assert!(
            api::accrue_storage_rewards(&mut runtime, &core())
                .await?
                .is_err()
        );
        runtime.storage.rollback().await?;
        runtime.set_context(1, None, None, None).await;
        for (node, _) in &fixture.hosts {
            assert_eq!(
                api::reward_balance(&mut runtime, *node).await??,
                Decimal::default()
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn storage_funding_is_height_bound_capped_and_core_only() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let identity = runtime
        .get_or_create_identity(&random_x_only_pubkey())
        .await?;
    let signer = Signer::Id(identity);
    let holder = HolderRef::from(&signer);
    token::issue_to(&mut runtime, &core(), holder.clone(), Decimal::from("1000")).await??;
    assert!(
        token::allocate_storage_emission(&mut runtime, &core(), holder.clone(), Decimal::default())
            .await?
            .is_err()
    );
    let emission = token::mint_emission(&mut runtime, &core(), false).await??;
    assert!(
        token::allocate_storage_emission(
            &mut runtime,
            &signer,
            holder.clone(),
            emission.storage_unminted
        )
        .await
        .is_err()
    );
    assert!(
        api::accrue_storage_rewards(&mut runtime, &signer)
            .await
            .is_err()
    );
    for amount in [
        Decimal::from("-1"),
        add_decimal(
            emission.storage_unminted,
            Decimal::from("0.000000000000000001"),
        )?,
    ] {
        assert!(
            token::allocate_storage_emission(&mut runtime, &core(), holder.clone(), amount)
                .await?
                .is_err()
        );
    }
    let supply = token::total_supply(&mut runtime).await?;
    token::allocate_storage_emission(&mut runtime, &core(), holder.clone(), Decimal::default())
        .await??;
    assert_eq!(token::total_supply(&mut runtime).await?, supply);
    assert!(
        token::allocate_storage_emission(&mut runtime, &core(), holder.clone(), Decimal::default())
            .await?
            .is_err()
    );
    at_height(&mut runtime, 2).await?;
    token::mint_emission(&mut runtime, &core(), false).await??;
    at_height(&mut runtime, 3).await?;
    assert!(
        token::allocate_storage_emission(&mut runtime, &core(), holder, Decimal::default())
            .await?
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn exhaustion_preserves_shared_and_distinct_survivors_across_account_flushes() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    // Two common hosts and two unique peers per file force the common
    // accounts to reload after the 128-entry settlement cache fills.
    let files = 65;
    let keys: Vec<_> = (0..2 + 2 * files).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, files, &keys).await?;
    for (_, signer) in &fixture.hosts {
        staking::add_stake(&mut runtime, signer, Decimal::from("3000")).await??;
    }
    let mut groups = Vec::new();
    for (i, file) in fixture.agreements.iter().enumerate() {
        let mut members = Vec::new();
        for index in [0, 1, 2 + 2 * i, 3 + 2 * i] {
            let (node, signer) = &fixture.hosts[index];
            api::join_agreement(&mut runtime, signer, file).await??;
            members.push(*node);
        }
        let weight = api::get_agreement(&mut runtime, file)
            .await?
            .unwrap()
            .storage_weight;
        groups.push((weight, members.len(), members));
    }
    fixture.challenge(&mut runtime, 0, 0).await?;
    staking::slash(
        &mut runtime,
        &core(),
        fixture.hosts[0].0,
        sub_decimal(Decimal::from("3000"), Decimal::from("0.000000000000000001"))?,
    )
    .await??;
    at_height(&mut runtime, 2016).await?;
    let mut oracle = Oracle::default();
    oracle.accrue_for(&mut runtime, &groups).await?;
    assert_eq!(
        api::expire_challenges(&mut runtime, &core(), 2016).await?,
        1
    );
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core()).await??,
        1
    );
    oracle.check(&mut runtime).await?;
    for (_, count, members) in &mut groups {
        assert_eq!(members.remove(0), fixture.hosts[0].0);
        *count = members.len();
    }
    at_height(&mut runtime, 2017).await?;
    oracle.accrue_for(&mut runtime, &groups).await?;
    for index in [0, 1, 2, fixture.hosts.len() - 1] {
        let (node, signer) = &fixture.hosts[index];
        oracle.claim(&mut runtime, *node, signer).await?;
    }
    Ok(())
}

#[tokio::test]
async fn concurrent_exhaustions_reweight_a_shared_file_and_preserve_earned_rewards() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..130).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
    fixture.join(&mut runtime, Decimal::from("1000")).await?;
    let mut extra_files = Vec::new();
    for (offset, victim) in [(1, 1usize), (2, 128)] {
        let file = api::create_agreement(
            &mut runtime,
            &fixture.hosts[victim].1,
            make_descriptor(
                format!("extra-{offset}"),
                vec![1; 32],
                256,
                1024,
                "file.txt".into(),
            ),
        )
        .await??
        .agreement_id;
        for member in [victim, 2, 3] {
            api::join_agreement(&mut runtime, &fixture.hosts[member].1, &file).await??;
        }
        api::create_challenge_for_agreement(
            &mut runtime,
            &fixture.hosts[victim].1,
            &file,
            fixture.hosts[victim].0,
            0,
            valid_seed_field(offset).bytes.to_vec(),
        )
        .await??;
        extra_files.push(file);
    }
    fixture.challenge(&mut runtime, 0, 0).await?;
    for index in [1, 128] {
        staking::slash(
            &mut runtime,
            &core(),
            fixture.hosts[index].0,
            sub_decimal(Decimal::from("1000"), Decimal::from("0.000000000000000001"))?,
        )
        .await??;
    }
    let mut oracle = Oracle::default();
    at_height(&mut runtime, 2016).await?;
    oracle.accrue(&mut runtime).await?;
    let file = &fixture.agreements[0];
    for replay in [false, true] {
        if !replay {
            runtime.storage.savepoint().await?;
        }
        assert_eq!(
            api::expire_challenges(&mut runtime, &core(), 2016).await?,
            3
        );
        assert_eq!(
            api::settle_expired_challenges(&mut runtime, &core()).await??,
            3
        );
        for index in [0, 1, 128] {
            let id = fixture.hosts[index].0;
            assert!(!api::is_node_in_agreement(&mut runtime, file, id).await?);
            assert!(!api::has_storage_obligations(&mut runtime, id).await?);
        }
        assert_eq!(
            api::get_agreement_nodes(&mut runtime, file)
                .await?
                .iter()
                .filter(|m| m.active)
                .count(),
            127
        );
        oracle.check(&mut runtime).await?;
        if !replay {
            api::claim_rewards(&mut runtime, &fixture.hosts[1].1).await??;
            runtime.storage.rollback().await?;
            runtime = Runtime::new_with(
                runtime.engine.clone(),
                Runtime::new_linkers(&runtime.engine)?,
                runtime.component_cache.clone(),
                Storage::builder()
                    .height(2016)
                    .conn(runtime.get_storage_conn())
                    .build(),
            )
            .await?;
            assert_eq!(
                api::get_agreement_nodes(&mut runtime, file)
                    .await?
                    .iter()
                    .filter(|m| m.active)
                    .count(),
                130
            );
            oracle.check(&mut runtime).await?;
        }
    }
    at_height(&mut runtime, 2017).await?;
    oracle.accrue(&mut runtime).await?;
    api::join_agreement(&mut runtime, &fixture.hosts[129].1, &extra_files[0]).await??;
    for index in [0, 1, 128] {
        let (_, signer) = &fixture.hosts[index];
        staking::add_stake(&mut runtime, signer, Decimal::from("1000")).await??;
        api::join_agreement(&mut runtime, signer, file).await??;
    }
    at_height(&mut runtime, 2018).await?;
    oracle.accrue(&mut runtime).await?;
    for (node, signer) in &fixture.hosts {
        oracle.claim(&mut runtime, *node, signer).await?;
    }
    Ok(())
}

#[tokio::test]
async fn storage_reward_atoms_can_exceed_the_whole_integer_conversion_ceiling() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
    fixture.join(&mut runtime, Decimal::from("1000")).await?;
    token::issue_to(
        &mut runtime,
        &core(),
        HolderRef::from(&fixture.hosts[0].1),
        Decimal::from("1e54"),
    )
    .await??;
    let mut oracle = Oracle::default();
    for height in 2..=4 {
        at_height(&mut runtime, height).await?;
        let amount = oracle.accrue(&mut runtime).await?;
        assert!(atoms(amount) > (BigInt::from(1) << 256) / BigInt::from(10u64).pow(18));
    }
    for (node, signer) in &fixture.hosts {
        oracle.claim(&mut runtime, *node, signer).await?;
    }
    Ok(())
}

#[tokio::test]
async fn failed_payout_restores_credit_and_a_different_signer_cannot_claim_it() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
    for (_, signer) in &fixture.hosts[..3] {
        staking::add_stake(&mut runtime, signer, Decimal::from("1000")).await??;
        api::join_agreement(&mut runtime, signer, &fixture.agreements[0]).await??;
    }
    let mut oracle = Oracle::default();
    at_height(&mut runtime, 2).await?;
    oracle.accrue(&mut runtime).await?;
    let (node, signer) = &fixture.hosts[0];
    let claimable = api::reward_balance(&mut runtime, *node).await??;
    assert!(claimable > Decimal::default());
    assert_eq!(
        api::claim_rewards(&mut runtime, &fixture.hosts[3].1).await??,
        Decimal::default()
    );
    assert_eq!(api::reward_balance(&mut runtime, *node).await??, claimable);

    runtime.storage.savepoint().await?;
    let conn = runtime.get_storage_conn();
    let contract_id = get_contract_id_from_address(&conn, &address())
        .await?
        .unwrap();
    let signer_id = get_contract_signer_id(&conn, contract_id).await?.unwrap();
    let escrow = token::balance(&mut runtime, HolderRef::SignerId(signer_id))
        .await?
        .unwrap();
    // Use the trusted host's gas-hold capability to force an underfunded escrow;
    // ordinary transaction signers cannot debit a contract's balance this way.
    token::hold(
        &mut runtime,
        &Signer::Core(Box::new(Signer::new_contract(contract_id, signer_id))),
        escrow,
    )
    .await??;
    assert!(api::claim_rewards(&mut runtime, signer).await?.is_err());
    assert_eq!(api::reward_balance(&mut runtime, *node).await??, claimable);
    runtime.storage.rollback().await?;
    oracle.claim(&mut runtime, *node, signer).await?;
    Ok(())
}
#[tokio::test]
async fn exhausted_replicas_stop_earning_until_a_replacement_joins() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
    let file = &fixture.agreements[0];
    for (_, signer) in &fixture.hosts[..3] {
        staking::add_stake(
            &mut runtime,
            signer,
            pending_floor(fixture.requirements[0])?,
        )
        .await??;
        api::join_agreement(&mut runtime, signer, file).await??;
    }

    let mut oracle = Oracle::default();
    let mut height = 2;
    at_height(&mut runtime, height).await?;
    assert!(oracle.accrue(&mut runtime).await? > Decimal::default());
    for (node, signer) in &fixture.hosts[..3] {
        let challenge = api::create_challenge_for_agreement(
            &mut runtime,
            signer,
            file,
            *node,
            height,
            valid_seed_field(height).bytes.to_vec(),
        )
        .await??;
        height = challenge.deadline_height + 1;
        at_height(&mut runtime, height).await?;
        api::expire_challenges(&mut runtime, &core(), height).await?;
        api::settle_expired_challenges(&mut runtime, &core()).await??;
        assert!(!api::is_node_in_agreement(&mut runtime, file, *node).await?);
    }
    assert_eq!(oracle.accrue(&mut runtime).await?, Decimal::default());

    let replacement = &fixture.hosts[3].1;
    staking::add_stake(
        &mut runtime,
        replacement,
        pending_floor(fixture.requirements[0])?,
    )
    .await??;
    assert!(
        !api::join_agreement(&mut runtime, replacement, file)
            .await??
            .activated
    );
    at_height(&mut runtime, height + 1).await?;
    assert!(oracle.accrue(&mut runtime).await? > Decimal::default());
    Ok(())
}
