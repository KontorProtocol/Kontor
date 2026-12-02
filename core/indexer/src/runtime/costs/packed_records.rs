use anyhow::Result;
use futures_util::TryStreamExt;
use indexer_types::{Payment, deserialize, serialize};
use stdlib::{KeyElement, KeyPath};

use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::fuel::{FuelDiscriminants, FuelGauge};
use crate::runtime::token::api as token;
use crate::runtime::wit::Signer;
use crate::runtime::wit::kontor::built_in::context::HolderRef;
use crate::runtime::{
    ContractAddress, Decimal, Integer, Runtime, TransactionContext, from_wave_expr, to_wave_expr,
};
use crate::test_utils::test_runtime;

async fn measure(
    rt: &mut Runtime,
    addr: &ContractAddress,
    signer: Option<&Signer>,
    expr: &str,
) -> Result<String> {
    let payment = signer.map(|s| Payment {
        signer_id: s.signer_id().unwrap(),
        gas_limit: rt.gas_limit_for_non_procs,
    });
    let limit = if payment.is_some() {
        rt.fuel_limit_for_non_procs()
    } else {
        rt.fuel_limit_for_view()?
    };
    let gauge = FuelGauge::with_profiling();
    rt.gauge = Some(gauge.clone());
    let outcome = rt.invoke(addr, signer, payment.as_ref(), expr, None).await;
    rt.gauge = None;
    let outcome = outcome?;
    let fuel = limit - outcome.remaining_fuel;
    let report = gauge.report()?;
    let profile = report.profile.unwrap();
    let calls = |op| profile.per_type.get(&op).map_or(0, |s| s.consumed_count);
    println!(
        "{expr}: call_budget_fuel={fuel} user_execution_fuel={} deposit_fuel={} system_fuel={} all_get={} all_set={}",
        report.usage.user_fuel,
        report.usage.deposit_fuel,
        report.usage.system_fuel,
        calls(FuelDiscriminants::Get),
        calls(FuelDiscriminants::Set)
    );
    Ok(outcome.result?)
}

#[tokio::test]
async fn packed_record_costs() -> Result<()> {
    let (mut rt, _dir, _name) = test_runtime().await?;
    rt.set_context(1, Some(TransactionContext::builder().build()), None, None)
        .await;
    rt.storage
        .insert_contract(
            "workload_storage",
            include_bytes!("../../../../../test-contracts/binaries/workload_storage.wasm.br"),
        )
        .await?;
    let addr = ContractAddress {
        name: "workload_storage".into(),
        height: 1,
        tx_index: 0,
    };
    let id = rt.storage.contract_id(&addr).await?.unwrap();
    let signer = Signer::Id(rt.get_or_create_identity(&random_x_only_pubkey()).await?);
    let editor = Signer::Id(rt.get_or_create_identity(&random_x_only_pubkey()).await?);
    let core = Signer::Core(Box::new(Signer::Nobody));
    for actor in [&signer, &editor] {
        token::issue_to(
            &mut rt,
            &core,
            HolderRef::from(actor),
            Decimal::from("10000"),
        )
        .await??;
    }
    rt.execute_api(Some(&signer), &addr, "init()").await?;

    let values = [1i64, 0, -3, 4].map(Integer::from);
    let [weight, index, credit, remainder] = values.map(to_wave_expr);
    let record =
        format!("{{weight: {weight}, index: {index}, credit: {credit}, remainder: {remainder}}}");
    rt.storage.savepoint().await?;
    rt.execute_api(Some(&signer), &addr, &format!("exercise-packed({record})"))
        .await?;
    let map_key = KeyPath::new().push_interned(2).push_element(&7u64);
    let reference: Vec<_> = values.iter().flat_map(KeyElement::encode).collect();
    assert_eq!(reference.len(), 132);
    for path in [&map_key, &KeyPath::new().push_interned(3)] {
        let raw = rt.storage.get(i64::MAX as u64, id, path).await?.unwrap();
        assert_eq!(deserialize::<Vec<u8>>(&raw)?, reference);
    }
    let gauge = FuelGauge::with_profiling();
    rt.gauge = Some(gauge.clone());
    let result = rt.execute(None, None, &addr, "sample(true, 7)").await?;
    rt.gauge = None;
    assert_eq!(
        from_wave_expr::<Option<Vec<String>>>(&result).unwrap(),
        ["1", "0", "-3", "4"]
    );
    let stats = gauge.report()?.profile.unwrap().per_type;
    assert_eq!(stats[&FuelDiscriminants::Get].consumed_count, 1);
    assert!(!stats.contains_key(&FuelDiscriminants::Exists));

    for corrupt in [
        reference[..131].to_vec(),
        [reference.as_slice(), &[0]].concat(),
        vec![0; 132],
    ] {
        rt.storage
            .set(id, &map_key, &serialize(&corrupt)?, None, None)
            .await?;
        assert!(
            rt.execute(None, None, &addr, "sample(true, 7)")
                .await
                .is_err()
        );
    }
    rt.storage.rollback().await?;

    for packed in [false, true] {
        // Start both layouts with identical account balances and deposit ownership.
        rt.storage.savepoint().await?;
        let read = format!("sample({packed}, 7)");
        let args = |values: [&str; 4]| format!("put-sample({packed}, 7, {values:?})");
        let initial = ["1", "0", "-3", "4"];
        let replaced = ["10", "20", "-30", "40"];
        measure(&mut rt, &addr, Some(&signer), &args(initial)).await?;
        let path = KeyPath::new()
            .push_interned(if packed { 2 } else { 1 })
            .push_element(&7u64);
        let leaves: Vec<_> = rt
            .storage
            .find_live_subtree(id, &path)
            .await?
            .try_collect()
            .await?;
        let bytes: u64 = leaves.iter().map(|r| r.path.len() as u64 + r.size).sum();
        let deposit: u64 = leaves.iter().map(|r| r.deposited_gas.unwrap()).sum();
        assert!(leaves.iter().all(|r| r.depositor == signer.signer_id()));
        println!(
            "packed={packed} rows={} live_bytes={bytes} deposit_gas={deposit}",
            leaves.len()
        );
        assert_eq!(leaves.len(), if packed { 1 } else { 4 });
        assert_eq!(
            from_wave_expr::<Option<Vec<String>>>(&measure(&mut rt, &addr, None, &read).await?)
                .unwrap(),
            initial
        );
        measure(
            &mut rt,
            &addr,
            Some(&signer),
            &format!("increment-sample({packed}, 7)"),
        )
        .await?;
        assert_eq!(
            from_wave_expr::<Option<Vec<String>>>(&rt.execute_api(None, &addr, &read).await?)
                .unwrap(),
            ["2", "1", "-2", "5"]
        );
        measure(&mut rt, &addr, Some(&signer), &args(replaced)).await?;
        measure(
            &mut rt,
            &addr,
            Some(&signer),
            &format!("set-credit({packed}, 7, \"99\")"),
        )
        .await?;
        let observed = measure(&mut rt, &addr, None, &read).await?;
        assert_eq!(
            from_wave_expr::<Option<Vec<String>>>(&observed).unwrap(),
            ["10", "20", "99", "40"]
        );
        assert_eq!(
            from_wave_expr::<Option<String>>(
                &measure(&mut rt, &addr, None, &format!("credit({packed}, 7)")).await?
            )
            .as_deref(),
            Some("99")
        );
        rt.storage.savepoint().await?;
        measure(
            &mut rt,
            &addr,
            Some(&editor),
            &format!("set-credit({packed}, 7, \"100\")"),
        )
        .await?;
        let after: Vec<_> = rt
            .storage
            .find_live_subtree(id, &path)
            .await?
            .try_collect()
            .await?;
        let moved: Vec<_> = after
            .iter()
            .filter(|r| r.depositor == editor.signer_id())
            .collect();
        assert_eq!(moved.len(), 1);
        assert_eq!(
            moved[0].path.as_slice(),
            if packed {
                path.clone()
            } else {
                path.push_interned(2)
            }
            .as_ref()
        );
        println!(
            "packed={packed} editor_deposit_gas={}",
            moved[0].deposited_gas.unwrap()
        );
        rt.storage.rollback().await?;
        rt.storage.savepoint().await?;
        assert_eq!(
            measure(
                &mut rt,
                &addr,
                Some(&signer),
                &format!("remove-sample({packed}, 7)")
            )
            .await?,
            "true"
        );
        assert!(
            from_wave_expr::<Option<Vec<String>>>(&rt.execute_api(None, &addr, &read).await?)
                .is_none()
        );
        rt.storage.rollback().await?;
        assert_eq!(rt.execute_api(None, &addr, &read).await?, observed);
        rt.storage.rollback().await?;
    }
    Ok(())
}
