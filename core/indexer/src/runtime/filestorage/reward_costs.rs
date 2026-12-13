use std::collections::BTreeMap;
use std::ops::AsyncFnOnce;
use std::time::Instant;

use anyhow::{Result, ensure};
use serde_json::json;

use super::api;
use super::settlement_tests::{StorageFixture, at_height};
use crate::protocol::v1::lifecycle::run_block_lifecycle;
use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::costs::snapshot;
use crate::runtime::fuel::FuelGauge;
use crate::runtime::numerics::sub_decimal;
use crate::runtime::staking::api as staking;
use crate::runtime::token::api as token;
use crate::runtime::wit::Signer;
use crate::runtime::{Decimal, Runtime};
use crate::test_utils::{test_runtime, valid_seed_field};

async fn measured<T>(
    runtime: &mut Runtime,
    operation: &str,
    members: usize,
    files: usize,
    call: impl AsyncFnOnce(&mut Runtime) -> Result<T>,
) -> Result<T> {
    let gauge = FuelGauge::with_profiling();
    runtime.gauge = Some(gauge.clone());
    let started = Instant::now();
    let result = call(runtime).await?;
    let elapsed = started.elapsed();
    runtime.gauge = None;
    let report = gauge.report()?;
    let profile = report.profile.unwrap();
    let operations: BTreeMap<_, _> = profile
        .per_type
        .into_iter()
        .map(|(kind, stats)| (format!("{kind:?}"), stats.consumed_count))
        .collect();
    println!(
        "REWARD_COST {}",
        json!({
            "operation": operation,
            "members": members,
            "files": files,
            "elapsed_us": elapsed.as_micros(),
            "consumed_host_fuel": profile.consumed_host_fuel,
            "user_fuel": report.usage.user_fuel,
            "system_fuel": report.usage.system_fuel,
            "deposit_fuel": report.usage.deposit_fuel,
            "host_operations": operations,
        })
    );
    Ok(result)
}

#[tokio::test]
#[ignore = "manual reward fuel and storage cost measurements"]
async fn reward_costs_across_membership_and_file_counts() -> Result<()> {
    let core = Signer::Core(Box::new(Signer::Nobody));
    for (members, files) in [
        (4, 1),
        (9, 1),
        (32, 1),
        (130, 1),
        (4, 16),
        (4, 64),
        (4, 1024),
    ] {
        let (mut runtime, _dir, _name) = test_runtime().await?;
        let keys: Vec<_> = (0..members).map(|_| random_x_only_pubkey()).collect();
        let fixture = StorageFixture::new(&mut runtime, files, &keys).await?;
        let bond = Decimal::from("9000");
        for (_, signer) in &fixture.hosts {
            staking::add_stake(&mut runtime, signer, bond).await??;
            for file in &fixture.agreements {
                api::join_agreement(&mut runtime, signer, file).await??;
            }
        }
        let (node, signer) = &fixture.hosts[0];
        let file = &fixture.agreements[0];
        at_height(&mut runtime, 2).await?;
        token::mint_emission(&mut runtime, &core, false).await??;
        measured(&mut runtime, "accrue", members, files, async |rt| {
            Ok(api::accrue_storage_rewards(rt, &core).await??)
        })
        .await?;
        let expected = api::reward_balance(&mut runtime, *node).await??;
        ensure!(expected > Decimal::default());
        let paid = measured(&mut runtime, "claim", members, files, async |rt| {
            Ok(api::claim_rewards(rt, signer).await??)
        })
        .await?;
        ensure!(paid == expected);
        measured(&mut runtime, "leave", members, files, async |rt| {
            Ok(api::leave_agreement(rt, signer, file).await??)
        })
        .await?;
        measured(&mut runtime, "join", members, files, async |rt| {
            Ok(api::join_agreement(rt, signer, file).await??)
        })
        .await?;

        fixture.challenge(&mut runtime, 0, 2).await?;
        staking::slash(
            &mut runtime,
            &core,
            *node,
            sub_decimal(bond, Decimal::from("0.000000000000000001"))?,
        )
        .await??;
        at_height(&mut runtime, 2018).await?;
        for _ in 0..5 {
            runtime.storage.savepoint().await?;
            measured(&mut runtime, "exhaust", members, files, async |rt| {
                ensure!(api::expire_challenges(rt, &core, 2018).await? == 1);
                ensure!(api::settle_expired_challenges(rt, &core).await?? == 1);
                Ok(())
            })
            .await?;
            ensure!(!api::has_storage_obligations(&mut runtime, *node).await?);
            ensure!(api::get_node_reservation(&mut runtime, *node).await? == Decimal::default());
            runtime.storage.rollback().await?;
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "manual challenge index lifecycle costs"]
async fn conditional_challenge_index_costs() -> Result<()> {
    let core = Signer::Core(Box::new(Signer::Nobody));
    for files in [1, 32, 65, 129, 256] {
        let (mut runtime, _dir, _name) = test_runtime().await?;
        runtime.set_context(1, None, None, None).await;
        let keys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
        let fixture = measured(&mut runtime, "agreements", 3, files, async |rt| {
            StorageFixture::new(rt, files, &keys).await
        })
        .await?;
        measured(&mut runtime, "memberships", 3, files, async |rt| {
            fixture.join(rt, Decimal::from("9000")).await
        })
        .await?;
        for cycle in 0..5 {
            runtime.storage.savepoint().await?;
            let height = 2;
            at_height(&mut runtime, height).await?;
            let challenges = measured(&mut runtime, "challenge_create", 3, files, async |rt| {
                let mut ids = Vec::new();
                for file in 0..files {
                    ids.push(fixture.challenge(rt, file, height).await?);
                }
                Ok(ids)
            })
            .await?;
            snapshot(&runtime, &format!("challenges_active_{cycle}"), files).await?;
            let height = height + 2016;
            at_height(&mut runtime, height).await?;
            measured(&mut runtime, "challenge_expire", 3, files, async |rt| {
                ensure!(api::expire_challenges(rt, &core, height).await? == files as u64);
                Ok(())
            })
            .await?;
            measured(&mut runtime, "challenge_settle", 3, files, async |rt| {
                ensure!(api::settle_expired_challenges(rt, &core).await?? == files as u64);
                Ok(())
            })
            .await?;
            for id in challenges {
                ensure!(
                    api::get_challenge(&mut runtime, &id).await?.unwrap().status
                        == api::ChallengeStatus::Settled
                );
            }
            snapshot(&runtime, &format!("challenges_settled_{cycle}"), files).await?;
            runtime.storage.rollback().await?;
            runtime.set_context(1, None, None, None).await;
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "manual whole lifecycle timing for concurrent misses and exhausted portfolios"]
async fn penalty_lifecycle_costs() -> Result<()> {
    let core = Signer::Core(Box::new(Signer::Nobody));
    for (members, files, misses, exhausted) in [
        (3, 1, 1, 0),
        (130, 1, 1, 0),
        (3, 129, 129, 0),
        (3, 256, 256, 0),
        (3, 128, 2, 2),
        (3, 1024, 1, 1),
        (13, 1024, 1, 1),
    ] {
        let (mut runtime, _dir, _name) = test_runtime().await?;
        let keys: Vec<_> = (0..members).map(|_| random_x_only_pubkey()).collect();
        let fixture = StorageFixture::new(&mut runtime, files, &keys).await?;
        let bond = Decimal::from("9000");
        fixture.join(&mut runtime, bond).await?;
        // Seal the registry in a prior block to isolate deadline work.
        api::record_block_root(&mut runtime, &core).await??;
        at_height(&mut runtime, 2).await?;
        let mut challenges = Vec::new();
        for index in 0..misses {
            let (node, signer) = &fixture.hosts[if exhausted == 0 { 0 } else { index }];
            if exhausted != 0 {
                let initial = if index == 0 {
                    bond
                } else {
                    Decimal::from("1000")
                };
                staking::slash(
                    &mut runtime,
                    &core,
                    *node,
                    sub_decimal(initial, Decimal::from("0.000000000000000001"))?,
                )
                .await??;
            }
            let challenge = api::create_challenge_for_agreement(
                &mut runtime,
                signer,
                &fixture.agreements[index],
                *node,
                2,
                valid_seed_field(1).bytes.to_vec(),
            )
            .await??;
            challenges.push(challenge.challenge_id);
        }
        at_height(&mut runtime, 2018).await?;
        let operation = format!("lifecycle_misses_{misses}_exhausted_{exhausted}");
        for _ in 0..10 {
            runtime.storage.savepoint().await?;
            measured(&mut runtime, &operation, members, files, async |rt| {
                run_block_lifecycle(rt, 2018, [17; 32]).await
            })
            .await?;
            for id in &challenges {
                ensure!(
                    api::get_challenge(&mut runtime, id).await?.unwrap().status
                        == api::ChallengeStatus::Settled
                );
            }
            for (node, _) in &fixture.hosts[..exhausted] {
                ensure!(!api::has_storage_obligations(&mut runtime, *node).await?);
                ensure!(
                    api::get_node_reservation(&mut runtime, *node).await? == Decimal::default()
                );
            }
            runtime.storage.rollback().await?;
        }
    }
    Ok(())
}
