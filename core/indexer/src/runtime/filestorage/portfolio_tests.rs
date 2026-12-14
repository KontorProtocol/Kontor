use anyhow::Result;

use super::api;
use super::settlement_tests::{StorageFixture, at_height, pending_floor};
use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::numerics::{add_decimal, mul_decimal, sub_decimal};
use crate::runtime::staking::api as staking;
use crate::runtime::token::api as token;
use crate::runtime::wit::Signer;
use crate::runtime::wit::kontor::built_in::context::HolderRef;
use crate::runtime::{Decimal, Error, Runtime};
use crate::test_utils::{make_descriptor, test_runtime};

async fn check_portfolios(runtime: &mut Runtime, fixture: &StorageFixture) -> Result<()> {
    let challenges = api::get_active_challenges(runtime).await?;
    for (node, _) in &fixture.hosts {
        let mut files = 0;
        let mut base = Decimal::default();
        for id in &fixture.agreements {
            let file = api::get_agreement(runtime, id).await?.unwrap();
            let member = api::is_node_in_agreement(runtime, id, *node).await?;
            if member && file.status == api::AgreementStatus::Active {
                files += 1;
            }
            if member
                || challenges
                    .iter()
                    .any(|c| c.prover_id == *node && c.agreement_id == *id)
            {
                base = add_decimal(base, file.required_collateral)?;
            }
        }
        // Independently pinned with the SDK decimal backend for zero through three files.
        let multiplier = match files {
            0 | 1 => "28.307176798805121818",
            2 => "22.640425613334451123",
            3 => "19.640048036788354317",
            _ => panic!("missing test vector"),
        };
        assert_eq!(api::get_node_reservation(runtime, *node).await?, base);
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
        for (i, (id, host)) in fixture.hosts.iter().enumerate() {
            let quote = api::quote_join(&mut runtime, *id, file).await??;
            assert!(quote.allowed && !quote.retained);
            assert_eq!(quote.would_activate, i == 2);
            let before = api::get_node_reservation(&mut runtime, *id).await?;
            assert_eq!(
                quote.admission_floor,
                pending_floor(add_decimal(before, quote.base)?)?
            );
            let joined = api::join_agreement(&mut runtime, host, file).await??;
            assert_eq!(joined.activated, quote.would_activate);
            assert_eq!(
                quote.ongoing_floor,
                api::get_host_portfolio(&mut runtime, *id)
                    .await??
                    .storage_collateral_required
            );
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
    let reuse = api::quote_join(&mut runtime, *node, a).await??;
    assert!(reuse.retained && reuse.allowed && !reuse.would_activate);
    assert_eq!(reuse.admission_floor, pending_floor(total)?);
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
    let mut fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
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
        make_descriptor("later".into(), vec![1; 32], 256, 1024, "later.txt".into()),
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
    fixture.agreements.push(pending);
    check_portfolios(&mut runtime, &fixture).await
}

#[tokio::test]
async fn prospective_quotes_use_the_observed_ledger_and_never_reserve_a_slot() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let fixture = StorageFixture::new(
        &mut runtime,
        0,
        &[random_x_only_pubkey(), random_x_only_pubkey()],
    )
    .await?;
    let (node, host) = &fixture.hosts[0];
    let descriptor =
        |name: &str, size| make_descriptor(name.into(), vec![1; 32], size, 1024, "file.txt".into());
    assert!(
        api::quote_create_and_join(&mut runtime, *node, descriptor("bad", 3))
            .await?
            .is_err()
    );
    let first =
        api::quote_create_and_join(&mut runtime, *node, descriptor("proposed", 256)).await??;
    assert!(!first.allowed && !first.would_activate && !first.retained);
    assert_eq!(first.available_stake, Decimal::default());
    assert!(
        api::quote_join(&mut runtime, *node, "proposed")
            .await?
            .is_err()
    );
    let other = api::create_agreement(&mut runtime, host, descriptor("other", 256)).await??;
    assert_eq!(
        api::get_agreement(&mut runtime, &other.agreement_id)
            .await?
            .unwrap()
            .ledger_index,
        first.ledger_index
    );
    let proposed =
        api::quote_create_and_join(&mut runtime, *node, descriptor("proposed", 256)).await??;
    assert_eq!(proposed.ledger_index, first.ledger_index + 1);
    assert_ne!(proposed.base, first.base);
    let atom = Decimal::from("0.000000000000000001");
    staking::add_stake(
        &mut runtime,
        host,
        sub_decimal(proposed.admission_floor, atom)?,
    )
    .await??;
    assert!(
        !api::quote_create_and_join(&mut runtime, *node, descriptor("proposed", 256))
            .await??
            .allowed
    );
    staking::add_stake(&mut runtime, host, atom).await??;
    let quoted =
        api::quote_create_and_join(&mut runtime, *node, descriptor("proposed", 256)).await??;
    assert!(quoted.allowed);
    let id = api::create_agreement(&mut runtime, host, descriptor("proposed", 256))
        .await??
        .agreement_id;
    assert!(
        api::quote_create_and_join(&mut runtime, *node, descriptor("proposed", 256))
            .await?
            .is_err()
    );
    let actual = api::quote_join(&mut runtime, *node, &id).await??;
    assert_eq!(actual, quoted);
    api::join_agreement(&mut runtime, host, &id).await??;
    assert!(api::quote_join(&mut runtime, *node, &id).await?.is_err());
    assert_eq!(
        api::get_host_portfolio(&mut runtime, *node)
            .await??
            .storage_collateral_required,
        quoted.ongoing_floor
    );

    let (peer, signer) = &fixture.hosts[1];
    staking::add_stake(&mut runtime, signer, quoted.admission_floor).await??;
    at_height(&mut runtime, quoted.expires_at - 1).await?;
    let last = api::quote_join(&mut runtime, *peer, &id).await??;
    assert!(last.allowed);
    assert_eq!(last.height + 1, last.expires_at);
    at_height(&mut runtime, quoted.expires_at).await?;
    assert!(api::quote_join(&mut runtime, *peer, &id).await?.is_err());
    assert!(
        api::join_agreement(&mut runtime, signer, &id)
            .await?
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn blocked_full_withdrawal_can_be_cancelled_to_restore_exit_collateral() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 3, &keys).await?;
    let (id, host) = &fixture.hosts[0];
    let [a, b, _] = fixture.agreements.as_slice() else {
        unreachable!()
    };
    fixture.join(&mut runtime, Decimal::from("1000")).await?;
    fixture.challenge(&mut runtime, 2, 0).await?;
    let maturity = staking::begin_unstake(&mut runtime, host)
        .await??
        .pending
        .unwrap()
        .matures_at;
    let atom = Decimal::from("0.000000000000000001");
    let after_exit = pending_floor(fixture.requirements[1])?;
    let remaining = sub_decimal(after_exit, atom)?;
    let penalty = mul_decimal(fixture.requirements[2], Decimal::from("30"))?;
    fixture
        .reduce_bond(&mut runtime, add_decimal(penalty, remaining)?)
        .await?;
    let core = Signer::Core(Box::new(Signer::Nobody));
    at_height(&mut runtime, 2016).await?;
    api::expire_challenges(&mut runtime, &core, 2016).await?;
    api::settle_expired_challenges(&mut runtime, &core).await??;
    at_height(&mut runtime, maturity).await?;
    assert_eq!(
        staking::withdraw_stake(&mut runtime, host).await?,
        Err(Error::Message("unresolved storage obligations".into()))
    );
    assert!(staking::add_stake(&mut runtime, host, atom).await?.is_err());
    for file in [a, b] {
        assert_eq!(
            api::leave_agreement(&mut runtime, host, file).await?,
            Err(Error::Message(
                "insufficient collateral after departure".into()
            ))
        );
        assert!(api::is_node_in_agreement(&mut runtime, file, *id).await?);
    }
    check_portfolios(&mut runtime, &fixture).await?;
    assert!(
        staking::cancel_unstake(&mut runtime, &fixture.hosts[1].1)
            .await?
            .is_err()
    );
    let before = staking::get_stake(&mut runtime, host).await?.unwrap();
    assert_eq!(before.pending.map(|r| r.matures_at), Some(maturity));
    assert_eq!(before.stake, remaining);
    let balance = token::balance(&mut runtime, HolderRef::from(host))
        .await?
        .unwrap();
    let supply = token::total_supply(&mut runtime).await?;
    runtime.storage.savepoint().await?;
    let receipt = staking::cancel_unstake(&mut runtime, host).await??;
    assert_eq!((receipt.matures_at, receipt.bonded), (maturity, remaining));
    let gas = sub_decimal(supply, token::total_supply(&mut runtime).await?)?;
    assert_eq!(
        token::balance(&mut runtime, HolderRef::from(host)).await?,
        Some(sub_decimal(balance, gas)?)
    );
    assert!(staking::cancel_unstake(&mut runtime, host).await?.is_err());
    assert_eq!(
        staking::begin_unstake(&mut runtime, host)
            .await??
            .pending
            .map(|r| r.matures_at),
        Some(maturity + 2028)
    );
    runtime.storage.rollback().await?;
    assert_eq!(
        staking::get_stake(&mut runtime, host).await?.unwrap(),
        before
    );
    staking::cancel_unstake(&mut runtime, host).await??;
    staking::add_stake(&mut runtime, host, atom).await??;
    api::leave_agreement(&mut runtime, host, a).await??;
    assert_eq!(
        api::get_host_portfolio(&mut runtime, *id)
            .await??
            .storage_collateral_required,
        after_exit
    );
    check_portfolios(&mut runtime, &fixture).await
}

#[tokio::test]
async fn leaving_the_smaller_file_can_raise_the_floor_and_a_hold_can_block_either_exit()
-> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let mut fixture = StorageFixture::new(&mut runtime, 0, &keys).await?;
    let (node, host) = &fixture.hosts[0];
    // Freeze the small base at genesis. Two independent activations make the
    // later large file expensive enough that losing the discount raises the floor.
    let small = api::create_agreement(
        &mut runtime,
        host,
        make_descriptor("small".into(), vec![1; 32], 256, 1024, "small".into()),
    )
    .await??;
    let peers: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
    StorageFixture::new(&mut runtime, 2, &peers)
        .await?
        .join(&mut runtime, Decimal::from("1000"))
        .await?;
    let large = api::create_agreement(
        &mut runtime,
        host,
        make_descriptor(
            "large".into(),
            vec![1; 32],
            1 << 22,
            100 << 20,
            "large".into(),
        ),
    )
    .await??;
    for id in [large.agreement_id, small.agreement_id] {
        let file = api::get_agreement(&mut runtime, &id).await?.unwrap();
        fixture.requirements.push(file.required_collateral);
        fixture.agreements.push(id);
    }
    let large = &fixture.agreements[0];
    let small = &fixture.agreements[1];
    let total = add_decimal(fixture.requirements[0], fixture.requirements[1])?;
    fixture.join(&mut runtime, pending_floor(total)?).await?;
    let floor = api::get_host_portfolio(&mut runtime, *node)
        .await??
        .storage_collateral_required;
    assert!(floor < pending_floor(fixture.requirements[0])?);
    fixture.reduce_bond(&mut runtime, floor).await?;
    assert!(
        api::leave_agreement(&mut runtime, host, small)
            .await?
            .is_err()
    );
    check_portfolios(&mut runtime, &fixture).await?;
    runtime.storage.savepoint().await?;
    fixture.challenge(&mut runtime, 0, 0).await?;
    assert!(
        api::leave_agreement(&mut runtime, host, large)
            .await?
            .is_err()
    );
    check_portfolios(&mut runtime, &fixture).await?;
    runtime.storage.rollback().await?;
    api::leave_agreement(&mut runtime, host, large).await??;
    check_portfolios(&mut runtime, &fixture).await?;
    let blocked = api::quote_join(&mut runtime, *node, large).await??;
    assert!(!blocked.allowed && !blocked.would_activate);
    assert_eq!(blocked.admission_floor, pending_floor(total)?);
    assert_eq!(blocked.ongoing_floor, floor);
    assert!(
        api::join_agreement(&mut runtime, host, large)
            .await?
            .is_err()
    );
    staking::add_stake(
        &mut runtime,
        host,
        sub_decimal(blocked.admission_floor, floor)?,
    )
    .await??;
    api::join_agreement(&mut runtime, host, large).await??;
    check_portfolios(&mut runtime, &fixture).await
}

#[tokio::test]
async fn a_pending_hold_can_expire_before_another_file_activates() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
    let mut fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
    let (node, host) = &fixture.hosts[0];
    for (_, signer) in &fixture.hosts {
        staking::add_stake(&mut runtime, signer, Decimal::from("1000")).await??;
    }
    api::join_agreement(&mut runtime, host, &fixture.agreements[0]).await??;
    let expires_at = api::get_agreement(&mut runtime, &fixture.agreements[0])
        .await?
        .unwrap()
        .expires_at;
    at_height(&mut runtime, 2).await?;
    let later = api::create_agreement(
        &mut runtime,
        host,
        make_descriptor("later".into(), vec![1; 32], 256, 1024, "later.txt".into()),
    )
    .await??
    .agreement_id;
    fixture.agreements.push(later.clone());
    for (_, signer) in &fixture.hosts[1..] {
        api::join_agreement(&mut runtime, signer, &later).await??;
    }
    at_height(&mut runtime, expires_at).await?;
    let quoted = api::quote_join(&mut runtime, *node, &later).await??;
    assert!(quoted.allowed && quoted.would_activate);
    assert!(quoted.expires_at > expires_at);
    assert_eq!(
        quoted.admission_floor,
        pending_floor(add_decimal(fixture.requirements[0], quoted.base)?)?
    );
    check_portfolios(&mut runtime, &fixture).await?;
    api::leave_agreement(&mut runtime, host, &fixture.agreements[0]).await??;
    let released = api::quote_join(&mut runtime, *node, &later).await??;
    assert_eq!(released.admission_floor, pending_floor(quoted.base)?);
    assert!(
        api::join_agreement(&mut runtime, host, &later)
            .await??
            .activated
    );
    check_portfolios(&mut runtime, &fixture).await
}
