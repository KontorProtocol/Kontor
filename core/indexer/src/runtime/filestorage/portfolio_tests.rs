use anyhow::Result;

use super::api;
use super::settlement_tests::{StorageFixture, at_height};
use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::numerics::{add_decimal, mul_decimal, sub_decimal};
use crate::runtime::staking::api as staking;
use crate::runtime::wit::Signer;
use crate::runtime::{Decimal, Runtime};
use crate::test_utils::{make_descriptor, test_runtime};

async fn check_portfolios(runtime: &mut Runtime, fixture: &StorageFixture) -> Result<()> {
    let active = api::get_all_active_agreements(runtime).await?;
    for (node, _) in &fixture.hosts {
        let mut files = 0;
        for file in &active {
            if api::is_node_in_agreement(runtime, &file.agreement_id, *node).await? {
                files += 1;
            }
        }
        // Independently pinned with the SDK decimal backend for zero through three files.
        let multiplier = match files {
            0 | 1 => "28.307176798805121818",
            2 => "22.640425613334451123",
            3 => "19.640048036788354317",
            _ => panic!("missing test vector"),
        };
        let base = api::get_node_reservation(runtime, *node).await?;
        let p = api::get_host_portfolio(runtime, *node).await??;
        assert_eq!(p.active_files, files);
        assert_eq!(p.reserved_base, base);
        assert_eq!(
            p.storage_collateral_required,
            mul_decimal(base, Decimal::from(multiplier))?
        );
    }
    Ok(())
}

#[tokio::test]
async fn portfolio_discount_starts_at_activation_and_ends_at_departure() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 3, &keys).await?;
    let (node, signer) = &fixture.hosts[0];
    let [a, b, pending] = fixture.agreements.as_slice() else {
        unreachable!()
    };
    check_portfolios(&mut runtime, &fixture).await?;
    for (_, host) in &fixture.hosts {
        staking::add_stake(&mut runtime, host, Decimal::from("1000")).await??;
    }
    api::join_agreement(&mut runtime, signer, pending).await??;
    check_portfolios(&mut runtime, &fixture).await?;
    for file in [a, b] {
        for (i, (_, host)) in fixture.hosts.iter().enumerate() {
            let joined = api::join_agreement(&mut runtime, host, file).await??;
            assert_eq!(joined.activated, i == 2);
            check_portfolios(&mut runtime, &fixture).await?;
        }
    }
    let base = add_decimal(fixture.requirements[0], fixture.requirements[1])?;
    let total = add_decimal(base, fixture.requirements[2])?;
    fixture.challenge(&mut runtime, 0, 0).await?;
    api::leave_agreement(&mut runtime, signer, a).await??;
    let held = api::get_host_portfolio(&mut runtime, *node).await??;
    assert_eq!(held.reserved_base, total);
    assert_eq!(held.active_files, 1);
    check_portfolios(&mut runtime, &fixture).await?;
    api::join_agreement(&mut runtime, signer, a).await??;
    assert_eq!(api::get_node_reservation(&mut runtime, *node).await?, total);
    check_portfolios(&mut runtime, &fixture).await?;
    at_height(&mut runtime, 288).await?;
    check_portfolios(&mut runtime, &fixture).await?;
    api::leave_agreement(&mut runtime, signer, pending).await??;
    assert_eq!(api::get_node_reservation(&mut runtime, *node).await?, base);
    let core = Signer::Core(Box::new(Signer::Nobody));
    at_height(&mut runtime, 2016).await?;
    api::expire_challenges(&mut runtime, &core, 2016).await?;
    api::settle_expired_challenges(&mut runtime, &core).await??;
    assert_eq!(
        api::get_host_portfolio(&mut runtime, *node)
            .await??
            .active_files,
        2
    );
    check_portfolios(&mut runtime, &fixture).await
}

#[tokio::test]
async fn portfolio_follows_miss_exhaustion_and_rollback() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 3, &keys).await?;
    let core = Signer::Core(Box::new(Signer::Nobody));
    let node = fixture.hosts[0].0;
    let bond = Decimal::from("1000");
    fixture.join(&mut runtime, bond).await?;
    fixture.challenge(&mut runtime, 0, 0).await?;
    check_portfolios(&mut runtime, &fixture).await?;
    for exhaust in [false, true] {
        runtime.storage.savepoint().await?;
        if exhaust {
            staking::slash(
                &mut runtime,
                &core,
                node,
                sub_decimal(bond, fixture.requirements[0])?,
            )
            .await??;
        }
        at_height(&mut runtime, 2016).await?;
        api::expire_challenges(&mut runtime, &core, 2016).await?;
        api::settle_expired_challenges(&mut runtime, &core).await??;
        let p = api::get_host_portfolio(&mut runtime, node).await??;
        assert_eq!(p.active_files, if exhaust { 0 } else { 2 });
        assert_eq!(
            p.reserved_base,
            if exhaust {
                Decimal::default()
            } else {
                add_decimal(fixture.requirements[1], fixture.requirements[2])?
            }
        );
        check_portfolios(&mut runtime, &fixture).await?;
        runtime.storage.rollback().await?;
        runtime.set_context(0, None, None, None).await;
        check_portfolios(&mut runtime, &fixture).await?;
    }
    Ok(())
}

#[tokio::test]
async fn last_active_miss_preserves_the_pending_base_without_a_discount() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
    let core = Signer::Core(Box::new(Signer::Nobody));
    let (node, signer) = &fixture.hosts[0];
    for (_, host) in &fixture.hosts {
        staking::add_stake(&mut runtime, host, Decimal::from("1000")).await??;
        api::join_agreement(&mut runtime, host, &fixture.agreements[0]).await??;
    }
    fixture.challenge(&mut runtime, 0, 0).await?;
    // Reserve a new file late enough that its activation window stays open past the proof deadline.
    at_height(&mut runtime, 2015).await?;
    let pending = api::create_agreement(
        &mut runtime,
        signer,
        make_descriptor("later".into(), vec![1; 32], 16, 100, "later.txt".into()),
    )
    .await??
    .agreement_id;
    api::join_agreement(&mut runtime, signer, &pending).await??;
    at_height(&mut runtime, 2016).await?;
    api::expire_challenges(&mut runtime, &core, 2016).await?;
    api::settle_expired_challenges(&mut runtime, &core).await??;
    let p = api::get_host_portfolio(&mut runtime, *node).await??;
    let file = api::get_agreement(&mut runtime, &pending).await?.unwrap();
    assert_eq!(file.status, api::AgreementStatus::Pending);
    assert_eq!(p.active_files, 0);
    assert_eq!(p.reserved_base, file.required_collateral);
    check_portfolios(&mut runtime, &fixture).await
}
