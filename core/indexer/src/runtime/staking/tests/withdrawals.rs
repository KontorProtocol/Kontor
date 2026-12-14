use indexer_types::{Payment, TransactionRow};

use super::*;
use crate::database::queries::insert_transaction;
use crate::runtime::filestorage::settlement_tests::{StorageFixture, pending_floor};
use crate::runtime::staking::address;
use crate::runtime::{ExecutionError, TransactionContext};
use crate::test_utils::new_mock_transaction;

#[tokio::test]
async fn partial_payout_uses_current_surplus_and_closes_even_at_zero() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    runtime.set_context(1, None, None, None).await;
    let keys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
    let (id, host) = &fixture.hosts[0];
    let floor = pending_floor(fixture.requirements[0])?;
    let bond = add_decimal(floor, Decimal::from("120"))?;
    fixture.join(&mut runtime, bond).await?;
    let before = escrow(&mut runtime).await?;
    let status = api::get_withdrawal_status(&mut runtime, host).await??;
    assert_eq!(status.state, api::WithdrawalState::Bonded);
    assert_eq!(status.required_to_remain, floor);
    assert_eq!(status.surplus, Decimal::from("120"));
    for amount in ["-1", "0", "120.000000000000000001"] {
        assert!(
            api::begin_partial_unstake(&mut runtime, host, Decimal::from(amount))
                .await?
                .is_err()
        );
    }
    let requested = Decimal::from("100");
    let request = api::begin_partial_unstake(&mut runtime, host, requested)
        .await??
        .pending
        .unwrap();
    assert_eq!(request.kind, api::WithdrawalKind::Partial(requested));
    assert_eq!(request.matures_at, 2029);
    assert!(api::begin_unstake(&mut runtime, host).await?.is_err());
    assert!(
        api::begin_partial_unstake(&mut runtime, host, requested)
            .await?
            .is_err()
    );
    assert!(api::cancel_unstake(&mut runtime, host).await?.is_err());
    assert!(
        api::register_validator(&mut runtime, host, vec![7; 32], Decimal::default())
            .await?
            .is_err()
    );

    advance(&mut runtime, 2028).await?;
    let early = api::get_withdrawal_status(&mut runtime, host).await??;
    assert_eq!(early.state, api::WithdrawalState::Unbonding);
    assert_eq!(early.remaining_blocks, 1);
    assert!(api::withdraw_stake(&mut runtime, host).await?.is_err());
    advance(&mut runtime, 2029).await?;
    for (penalty, expected, outcome) in [
        (Decimal::default(), "100", api::PayoutOutcome::Full),
        (Decimal::from("60"), "60", api::PayoutOutcome::Partial),
        (Decimal::from("120"), "0", api::PayoutOutcome::Zero),
        (bond, "0", api::PayoutOutcome::Zero),
    ] {
        runtime.storage.savepoint().await?;
        let slash = api::slash(&mut runtime, &core(), *id, penalty).await??;
        assert_eq!(slash.cleared, None);
        let paid = Decimal::from(expected);
        let current = api::get_withdrawal_status(&mut runtime, &id.to_string()).await??;
        assert_eq!(current.state, api::WithdrawalState::Ready);
        assert_eq!(current.remaining_blocks, 0);
        assert_eq!(current.height, 2029);
        assert_eq!(current.pending.as_ref(), Some(&request));
        assert_eq!(current.estimated_payout, Some(paid));
        assert_eq!(current.blocker, None);
        let receipt = api::withdraw_stake(&mut runtime, host).await??;
        assert_eq!(receipt.request, request);
        assert_eq!(receipt.bonded_before, sub_decimal(bond, penalty)?);
        assert_eq!(receipt.required_to_remain, floor);
        assert_eq!(receipt.paid, paid);
        assert_eq!(receipt.requested, requested);
        assert_eq!(receipt.outcome, outcome);
        assert_eq!(
            receipt.limit,
            (paid < requested).then_some(api::PayoutLimit::AvailableStake)
        );
        let after = api::get_stake(&mut runtime, host).await?.unwrap();
        assert_eq!(after.pending, None);
        assert_eq!(after.stake, sub_decimal(slash.remaining, paid)?);
        assert_eq!(
            escrow(&mut runtime).await?,
            sub_decimal(sub_decimal(before, penalty)?, paid)?
        );
        assert!(api::withdraw_stake(&mut runtime, host).await?.is_err());
        runtime.storage.rollback().await?;
    }
    Ok(())
}

#[tokio::test]
async fn top_up_funds_new_service_without_resetting_the_partial_request() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    runtime.set_context(1, None, None, None).await;
    let keys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 2, &keys).await?;
    let (node, host) = &fixture.hosts[0];
    let file = &fixture.agreements[0];
    let amount = Decimal::from("100");
    api::add_stake(&mut runtime, host, amount).await??;
    let pending = api::begin_partial_unstake(&mut runtime, host, amount)
        .await??
        .pending;
    let quote = filestorage::quote_join(&mut runtime, *node, file).await??;
    assert!(!quote.allowed);
    assert_eq!(quote.available_stake, Decimal::default());
    assert!(
        filestorage::join_agreement(&mut runtime, host, file)
            .await?
            .is_err()
    );
    advance(&mut runtime, 2).await?;
    let topped = api::add_stake(&mut runtime, host, quote.admission_floor).await??;
    assert_eq!(topped.pending, pending);
    let funded = filestorage::quote_join(&mut runtime, *node, file).await??;
    assert!(funded.allowed);
    assert_eq!(funded.available_stake, quote.admission_floor);
    filestorage::join_agreement(&mut runtime, host, file).await??;
    let status = api::get_withdrawal_status(&mut runtime, host).await??;
    assert_eq!(status.required_to_remain, quote.admission_floor);
    assert_eq!(status.estimated_payout, Some(amount));
    for (_, peer) in &fixture.hosts[1..] {
        api::add_stake(&mut runtime, peer, amount).await??;
        filestorage::join_agreement(&mut runtime, peer, file).await??;
    }
    // A new join alone cannot consume the requested amount. A later penalty can.
    api::slash(&mut runtime, &core(), *node, Decimal::from("40")).await??;
    let quote2 = filestorage::quote_join(&mut runtime, *node, &fixture.agreements[1]).await??;
    assert_eq!(
        quote2.available_stake,
        sub_decimal(
            quote.admission_floor,
            quote.admission_floor.min(Decimal::from("40"))
        )?
    );
    assert!(!quote2.allowed);
    advance(&mut runtime, 2029).await?;
    let paid = api::withdraw_stake(&mut runtime, host).await??;
    assert_eq!(paid.paid, Decimal::from("60"));
    assert_eq!(paid.limit, Some(api::PayoutLimit::AvailableStake));
    assert_eq!(
        api::get_stake(&mut runtime, host).await?.unwrap().stake,
        quote.admission_floor
    );
    assert!(filestorage::is_node_in_agreement(&mut runtime, file, *node).await?);
    Ok(())
}

async fn confirmed_receipt(runtime: &Runtime) -> Result<Option<String>> {
    let mut rows = runtime.get_storage_conn().query(
        "SELECT r.value FROM contract_results r JOIN transactions t ON t.id=r.tx_id
         WHERE t.confirmed_height=2029 AND r.func='withdraw-stake' AND r.input_index=0 AND r.op_index=0",
        (),
    ).await?;
    let value = rows
        .next()
        .await?
        .map(|row| row.get::<String>(0))
        .transpose()?;
    assert!(rows.next().await?.is_none());
    Ok(value)
}

#[tokio::test]
async fn confirmed_payout_survives_closure_and_replays_after_rollback() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    runtime.set_context(1, None, None, None).await;
    let host = funded_signer(&mut runtime).await?;
    let amount = Decimal::from("100");
    api::add_stake(&mut runtime, &host, Decimal::from("320")).await??;
    let before = api::begin_partial_unstake(&mut runtime, &host, amount).await??;
    advance(&mut runtime, 2028).await?;
    let mut original = None;
    for replay in 0..2 {
        advance(&mut runtime, 2029).await?;
        let txid = new_mock_transaction(400).txid;
        let tx_id = insert_transaction(
            &runtime.get_storage_conn(),
            TransactionRow::builder()
                .height(2029)
                .confirmed_height(2029)
                .tx_index(0)
                .txid(txid.to_string())
                .build(),
        )
        .await?;
        runtime
            .set_context(
                2029,
                Some(TransactionContext {
                    tx_id: Some(tx_id),
                    tx_index: 0,
                    input_index: 0,
                    op_index: 0,
                    txid,
                }),
                None,
                None,
            )
            .await;
        let receipt = api::withdraw_stake(&mut runtime, &host).await??;
        assert_eq!(receipt.paid, amount);
        assert_eq!(receipt.limit, None);
        let encoded = confirmed_receipt(&runtime).await?.unwrap();
        assert_eq!(
            api::wave::withdraw_stake_parse_return_expr(&encoded)?,
            receipt
        );
        assert_eq!(escrow(&mut runtime).await?, Decimal::from("220"));
        assert_eq!(
            api::get_stake(&mut runtime, &host).await?.unwrap().pending,
            None
        );
        if replay == 0 {
            original = Some(encoded);
            runtime.storage.rollback_with_footprint(2028).await?;
            runtime.set_context(2028, None, None, None).await;
            assert_eq!(confirmed_receipt(&runtime).await?, None);
            assert_eq!(escrow(&mut runtime).await?, before.stake);
            assert_eq!(api::get_stake(&mut runtime, &host).await?.unwrap(), before);
        } else {
            assert_eq!(Some(encoded), original);
        }
    }
    api::register_validator(&mut runtime, &host, vec![7; 32], Decimal::default()).await??;
    Ok(())
}

#[tokio::test]
async fn failed_payout_restores_request_and_bond() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    runtime.set_context(1, None, None, None).await;
    let host = funded_signer(&mut runtime).await?;
    let amount = Decimal::from("100");
    api::add_stake(&mut runtime, &host, amount).await??;
    let before = api::begin_partial_unstake(&mut runtime, &host, amount).await??;
    advance(&mut runtime, 2029).await?;
    runtime.storage.savepoint().await?;
    let previous = runtime.start_usage();
    api::withdraw_stake(&mut runtime, &host).await??;
    let gas = runtime
        .finish_usage(previous)?
        .user_fuel
        .div_ceil(runtime.gas_to_fuel_multiplier);
    runtime.storage.rollback().await?;
    let result = runtime
        .execute(
            Some(&host),
            Some(Payment {
                signer_id: host.signer_id().unwrap(),
                gas_limit: gas - 1,
            }),
            &address(),
            "withdraw-stake()",
        )
        .await;
    assert!(matches!(result, Err(ExecutionError::Deterministic(_))));
    assert_eq!(api::get_stake(&mut runtime, &host).await?.unwrap(), before);
    assert_eq!(escrow(&mut runtime).await?, amount);
    assert_eq!(
        api::withdraw_stake(&mut runtime, &host).await??.paid,
        amount
    );
    Ok(())
}

#[tokio::test]
async fn exhaustion_records_full_clearance_but_keeps_partial_requests_pending() -> Result<()> {
    for partial in [false, true] {
        let (mut runtime, _dir, _name) = test_runtime().await?;
        let keys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
        let fixture = StorageFixture::new(&mut runtime, 1, &keys).await?;
        let (node, host) = &fixture.hosts[0];
        let floor = pending_floor(fixture.requirements[0])?;
        let atom = Decimal::from("0.000000000000000001");
        fixture
            .join(&mut runtime, add_decimal(floor, atom)?)
            .await?;
        fixture.challenge(&mut runtime, 0, 0).await?;
        let request = if partial {
            api::begin_partial_unstake(&mut runtime, host, atom).await??
        } else {
            api::begin_unstake(&mut runtime, host).await??
        }
        .pending
        .unwrap();
        advance(&mut runtime, 2016).await?;
        assert_eq!(
            filestorage::expire_challenges(&mut runtime, &core(), 2016).await?,
            1
        );
        runtime.storage.savepoint().await?;
        for replay in 0..2 {
            assert_eq!(
                filestorage::settle_expired_challenges(&mut runtime, &core()).await??,
                1
            );
            let mut rows = runtime.get_storage_conn().query(
                "SELECT value FROM contract_results WHERE height=2016 AND func='slash' AND status='Ok'",()).await?;
            let value = rows.next().await?.unwrap().get::<String>(0)?;
            assert!(rows.next().await?.is_none());
            drop(rows);
            let slash = api::wave::slash_parse_return_expr(&value)?;
            assert_eq!(slash.node_id, *node);
            assert_eq!(slash.remaining, Decimal::default());
            assert_eq!(slash.cleared.as_ref(), (!partial).then_some(&request));
            let account = api::get_stake(&mut runtime, host).await?.unwrap();
            assert_eq!(account.pending.as_ref(), partial.then_some(&request));
            if replay == 0 {
                runtime.storage.rollback().await?;
                assert_eq!(
                    api::get_stake(&mut runtime, host)
                        .await?
                        .unwrap()
                        .pending
                        .as_ref(),
                    Some(&request)
                );
            }
        }
        if partial {
            assert!(
                api::register_validator(&mut runtime, host, vec![7; 32], Decimal::from("10"))
                    .await?
                    .is_err()
            );
            let top_up = api::add_stake(&mut runtime, host, Decimal::from("1")).await??;
            assert_eq!(top_up.pending.as_ref(), Some(&request));
            advance(&mut runtime, request.matures_at).await?;
            assert_eq!(api::withdraw_stake(&mut runtime, host).await??.paid, atom);
        } else {
            assert_eq!(
                api::get_withdrawal_status(&mut runtime, host).await??.state,
                api::WithdrawalState::Unbonded
            );
            assert!(api::cancel_unstake(&mut runtime, host).await?.is_err());
        }
    }
    Ok(())
}

#[tokio::test]
async fn leaving_with_a_hold_reduces_surplus_without_a_slash() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 2, &keys).await?;
    let (node, host) = &fixture.hosts[0];
    let combined = add_decimal(fixture.requirements[0], fixture.requirements[1])?;
    let bond = pending_floor(combined)?;
    fixture.join(&mut runtime, bond).await?;
    let status = api::get_withdrawal_status(&mut runtime, host).await??;
    assert_eq!(
        status,
        api::get_withdrawal_status(&mut runtime, &keys[0]).await??
    );
    assert!(status.surplus > Decimal::default());
    let request = api::begin_partial_unstake(&mut runtime, host, status.surplus)
        .await??
        .pending
        .unwrap();
    advance(&mut runtime, 100).await?;
    fixture.challenge(&mut runtime, 0, 100).await?;
    filestorage::leave_agreement(&mut runtime, host, &fixture.agreements[0]).await??;
    advance(&mut runtime, request.matures_at).await?;
    let ready = api::get_withdrawal_status(&mut runtime, &node.to_string()).await??;
    assert_eq!(ready.required_to_remain, bond);
    assert_eq!(ready.estimated_payout, Some(Decimal::default()));
    let closed = api::withdraw_stake(&mut runtime, host).await??;
    assert_eq!(closed.outcome, api::PayoutOutcome::Zero);
    assert_eq!(closed.requested, status.surplus);
    assert_eq!(closed.bonded_before, bond);
    assert_eq!(closed.limit, Some(api::PayoutLimit::AvailableStake));
    Ok(())
}
