use anyhow::Result;
use indexer_types::Payment;
use num::BigUint;

use super::settlement_tests::{StorageFixture, at_height};
use super::{address, api};
use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::nft;
use crate::runtime::numerics::{add_decimal, sub_decimal};
use crate::runtime::token::api as token;
use crate::runtime::wit::Signer;
use crate::runtime::wit::kontor::built_in::context::HolderRef;
use crate::runtime::{
    ContractAddress, Decimal, ExecutionError, Integer, Runtime, TransactionContext,
};
use crate::test_utils::{make_descriptor, test_runtime};

// An independent rational oracle for both the runtime and the paid workload.
fn expected_fee(base: Decimal, numerator: u64, denominator: u64) -> Decimal {
    let atoms: BigUint = base.to_raw_units().to_string().parse().unwrap();
    let product = atoms * numerator;
    let mut units = &product / denominator;
    if (&product % denominator) * 2u64 >= BigUint::from(denominator) {
        units += 1u64;
    }
    Decimal::from_raw_units(Integer::from(units.to_string().as_str()))
}

pub(crate) fn creation_burn(base: Decimal) -> Decimal {
    expected_fee(base, 3, 1000)
}

fn core() -> Signer {
    Signer::Core(Box::new(Signer::Nobody))
}

async fn balance(runtime: &mut Runtime, holder: HolderRef) -> Result<Decimal> {
    Ok(token::balance(runtime, holder).await?.unwrap_or_default())
}

const LIMIT: u64 = 100_000;

// Measure execution independently of the token debit. Failed operations still
// pay for execution, but release their deposit and roll back the contract burn.
pub(super) async fn paid(
    runtime: &mut Runtime,
    actor: &Signer,
    payer: &Signer,
    target: &ContractAddress,
    expr: &str,
    limit: u64,
    expected: Option<Decimal>,
) -> Result<u64> {
    let owner = HolderRef::from(actor);
    let sponsor = HolderRef::from(payer);
    let liquid = balance(runtime, owner.clone()).await?;
    let funding = balance(runtime, sponsor.clone()).await?;
    let burned = balance(runtime, HolderRef::Burner).await?;
    let supply = token::total_supply(runtime).await?;
    let previous = runtime.start_usage();
    let result = runtime
        .execute(
            Some(actor),
            Some(Payment {
                signer_id: payer.signer_id().unwrap(),
                gas_limit: limit,
            }),
            target,
            expr,
        )
        .await;
    let usage = runtime.finish_usage(previous)?;
    match (&result, expected) {
        (Ok(value), Some(_)) if value.starts_with("ok(") => {}
        (Ok(value), None) if value.starts_with("err(") => {}
        (Err(ExecutionError::Deterministic(_)), None) => {}
        _ => panic!("unexpected result for {expr}: {result:?}"),
    }
    let unit = runtime.gas_to_fuel_multiplier;
    let gas = usage.user_fuel.div_ceil(unit).max(1);
    let execution = runtime.selected_pricing().execution_fee(gas)?;
    assert!(execution > Decimal::default());
    let fee = expected.unwrap_or_default();
    let total = add_decimal(fee, execution)?;
    if owner != sponsor {
        assert_eq!(
            sub_decimal(funding, balance(runtime, sponsor).await?)?,
            execution
        );
        assert_eq!(sub_decimal(liquid, balance(runtime, owner).await?)?, fee);
    } else {
        assert_eq!(sub_decimal(liquid, balance(runtime, owner).await?)?, total);
    }
    assert_eq!(
        sub_decimal(supply, token::total_supply(runtime).await?)?,
        total
    );
    assert_eq!(
        sub_decimal(balance(runtime, HolderRef::Burner).await?, burned)?,
        total
    );
    assert_eq!(balance(runtime, HolderRef::Core).await?, Decimal::default());
    Ok(gas + usage.deposit_fuel.div_ceil(unit))
}

#[tokio::test]
async fn creation_reserves_gas_then_burns_before_charging_new_deposits() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let signer = Signer::Id(
        runtime
            .get_or_create_identity(&random_x_only_pubkey())
            .await?,
    );
    let holder = HolderRef::from(&signer);
    runtime
        .set_context(1, Some(TransactionContext::builder().build()), None, None)
        .await;
    let descriptor = make_descriptor("fee".into(), vec![1; 32], 256, 1024, "fee.txt".into());
    let quote = api::quote_create(&mut runtime, descriptor.clone()).await??;
    let join = api::quote_create_and_join(
        &mut runtime,
        signer.signer_id().unwrap(),
        descriptor.clone(),
    )
    .await??;
    assert_eq!(
        (quote.base, quote.ledger_index),
        (join.base, join.ledger_index)
    );
    assert!(quote.burn > Decimal::default());
    assert_eq!(quote.burn, creation_burn(quote.base));
    let expr = api::wave::create_agreement_call_expr(descriptor.clone());
    let floor = token::floor(&mut runtime, holder.clone()).await?;
    let hold = runtime.selected_pricing().gas_hold(LIMIT)?;
    let exact = add_decimal(add_decimal(floor, hold)?, quote.burn)?;
    let atom = Decimal::from("0.000000000000000001");
    for short in [true, false, false] {
        runtime.storage.savepoint().await?;
        let funding = if short {
            sub_decimal(exact, atom)?
        } else {
            exact
        };
        token::issue_to(&mut runtime, &core(), holder.clone(), funding).await??;
        paid(
            &mut runtime,
            &signer,
            &signer,
            &address(),
            &expr,
            LIMIT,
            (!short).then_some(quote.burn),
        )
        .await?;
        assert_eq!(
            api::agreement_count(&mut runtime).await?,
            quote.ledger_index + u64::from(!short)
        );
        if short {
            assert!(api::get_agreement(&mut runtime, "fee").await?.is_none());
            assert_eq!(token::floor(&mut runtime, holder.clone()).await?, floor);
        } else {
            let file = api::get_agreement(&mut runtime, "fee").await?.unwrap();
            assert_eq!(file.required_collateral, quote.base);
            assert_eq!(file.storage_weight, quote.storage_weight);
            assert_eq!(file.expires_at, quote.expires_at);
            assert!(token::floor(&mut runtime, holder.clone()).await? > floor);
            assert!(
                api::quote_create(&mut runtime, descriptor.clone())
                    .await?
                    .is_err()
            );
            api::record_block_root(&mut runtime, &core()).await??;
        }
        runtime.storage.rollback().await?;
        assert_eq!(
            api::quote_create(&mut runtime, descriptor.clone()).await??,
            quote
        );
    }
    Ok(())
}

#[tokio::test]
async fn sponsored_mint_burns_once_and_only_commits_with_its_agreement() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys = [random_x_only_pubkey(), random_x_only_pubkey()];
    let fixture = StorageFixture::new(&mut runtime, 0, &keys).await?;
    let (node, actor) = &fixture.hosts[0];
    let payer = &fixture.hosts[1].1;
    runtime
        .set_context(1, Some(TransactionContext::builder().build()), None, None)
        .await;
    let descriptor = make_descriptor("art".into(), vec![1; 32], 256, 1024, "art.txt".into());
    let quote = api::quote_create(&mut runtime, descriptor.clone()).await??;
    assert_eq!(quote.burn, creation_burn(quote.base));
    let mint = nft::api::wave::mint_call_expr("nft", vec![], descriptor.clone());
    runtime.storage.savepoint().await?;
    let needed = paid(
        &mut runtime,
        actor,
        payer,
        &nft::address(),
        &mint,
        LIMIT,
        Some(quote.burn),
    )
    .await?;
    runtime.storage.rollback().await?;
    // Run out of gas near the end of the outer mint, after nested creation.
    paid(
        &mut runtime,
        actor,
        payer,
        &nft::address(),
        &mint,
        needed - 1,
        None,
    )
    .await?;
    assert!(nft::api::get_info(&mut runtime, "nft").await?.is_none());
    assert!(api::get_agreement(&mut runtime, "art").await?.is_none());
    assert_eq!(
        api::agreement_count(&mut runtime).await?,
        quote.ledger_index
    );
    paid(
        &mut runtime,
        actor,
        payer,
        &nft::address(),
        &mint,
        LIMIT,
        Some(quote.burn),
    )
    .await?;
    let info = nft::api::get_info(&mut runtime, "nft").await?.unwrap();
    assert_eq!(info.owner, HolderRef::from(actor));
    assert_eq!(info.agreement_id, "art");
    // A subsequent operation has its own gas hold and savepoint.
    paid(
        &mut runtime,
        actor,
        payer,
        &address(),
        r#"join-agreement("art")"#,
        LIMIT,
        None,
    )
    .await?;
    paid(
        &mut runtime,
        actor,
        payer,
        &address(),
        &api::wave::create_agreement_call_expr(descriptor),
        LIMIT,
        None,
    )
    .await?;
    assert!(!api::is_node_in_agreement(&mut runtime, "art", *node).await?);
    assert_eq!(
        api::agreement_count(&mut runtime).await?,
        quote.ledger_index + 1
    );
    assert_eq!(
        api::get_agreement(&mut runtime, "art")
            .await?
            .unwrap()
            .ledger_index,
        quote.ledger_index
    );
    api::record_block_root(&mut runtime, &core()).await??;
    Ok(())
}

#[tokio::test]
async fn departure_burns_only_for_an_allowed_active_exit() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
    fixture.join(&mut runtime, Decimal::from("1000")).await?;
    let (id, actor) = &fixture.hosts[0];
    let (other, payer) = &fixture.hosts[1];
    let file = &fixture.agreements[0];
    fixture.challenge(&mut runtime, 0, 0).await?;
    let quote = api::quote_leave(&mut runtime, *id, file).await??;
    assert_eq!(quote.blocked, None);
    assert_eq!((quote.eligible_before, quote.eligible_after), (4, 3));
    assert!(quote.retained);
    assert_eq!(quote.burn, expected_fee(fixture.requirements[0], 9, 16));
    assert!(quote.burn > Decimal::default());
    let exit = format!(r#"leave-agreement("{file}")"#);
    paid(
        &mut runtime,
        actor,
        payer,
        &address(),
        &exit,
        LIMIT,
        Some(quote.burn),
    )
    .await?;
    let portfolio = api::get_host_portfolio(&mut runtime, *id).await??;
    assert_eq!(portfolio.storage_collateral_required, quote.ongoing_floor);
    assert_eq!(portfolio.reserved_base, fixture.requirements[0]);
    let blocked = api::quote_leave(&mut runtime, *other, file).await??;
    assert_eq!(blocked.blocked, Some(api::LeaveBlocker::Replication));
    paid(&mut runtime, payer, actor, &address(), &exit, LIMIT, None).await?;
    assert_eq!(
        api::quote_leave(&mut runtime, *other, file).await??,
        blocked
    );
    api::create_agreement(
        &mut runtime,
        actor,
        make_descriptor(
            "pending".into(),
            vec![1; 32],
            256,
            1024,
            "pending.txt".into(),
        ),
    )
    .await??;
    api::join_agreement(&mut runtime, actor, "pending").await??;
    let pending = api::quote_leave(&mut runtime, *id, "pending").await??;
    assert_eq!(pending.blocked, Some(api::LeaveBlocker::Pending));
    at_height(&mut runtime, 288).await?;
    let expired = api::quote_leave(&mut runtime, *id, "pending").await??;
    assert_eq!(expired.blocked, None);
    assert_eq!(expired.burn, Decimal::default());
    paid(
        &mut runtime,
        actor,
        payer,
        &address(),
        r#"leave-agreement("pending")"#,
        LIMIT,
        Some(Decimal::default()),
    )
    .await?;
    assert_eq!(
        api::get_host_portfolio(&mut runtime, *id).await??,
        portfolio
    );
    Ok(())
}
