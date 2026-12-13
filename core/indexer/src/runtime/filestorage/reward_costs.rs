use std::collections::BTreeMap;
use std::ops::AsyncFnOnce;
use std::time::Instant;

use anyhow::{Result, ensure};
use serde_json::json;

use super::api;
use super::settlement_tests::{StorageFixture, at_height};
use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::costs::snapshot;
use crate::runtime::fuel::FuelGauge;
use crate::runtime::numerics::sub_decimal;
use crate::runtime::staking::api as staking;
use crate::runtime::token::api as token;
use crate::runtime::wit::Signer;
use crate::runtime::{Decimal, Runtime};
use crate::test_utils::test_runtime;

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
