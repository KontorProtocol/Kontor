use super::*;

const WEIGHT_SCALE: Integer = Integer::from_u128(10u128.pow(18));
const INDEX_SCALE: Integer = Integer::from_u128(10u128.pow(36));

fn sub(a: Integer, b: Integer) -> Result<Integer, Error> {
    let value = a.sub(b)?;
    if value < Integer::default() {
        return Err(Error::Validation("negative reward accounting value".into()));
    }
    Ok(value)
}

impl RewardAccount {
    fn accrue_to(&mut self, index: Integer) -> Result<(), Error> {
        let (units, remainder) = self.share_weight.checked_mul_add_div_rem(
            sub(index, self.settled_index)?,
            self.fractional_remainder,
            INDEX_SCALE,
        )?;
        self.claimable_units = self.claimable_units.add(units)?;
        self.fractional_remainder = remainder;
        self.settled_index = index;
        Ok(())
    }
}

fn settled_account<S: ReadStorage + 'static>(
    model: &ProtocolStateModel<S>,
    node_id: u64,
) -> Result<RewardAccount, Error> {
    let mut account = model
        .reward_accounts()
        .get(&node_id)
        .map(|entry| entry.load())
        .unwrap_or_default();
    account.accrue_to(model.reward_index())?;
    Ok(account)
}

pub(super) fn take_claimable(
    model: &ProtocolStateWriteModel<context::ProcStorage>,
    node_id: u64,
) -> Result<Decimal, Error> {
    let mut account = settled_account(model, node_id)?;
    let amount = Decimal::from_raw_units(account.claimable_units);
    if amount != Decimal::default() {
        account.claimable_units = Integer::default();
        model.reward_accounts().set(&node_id, account);
    }
    Ok(amount)
}

pub(super) fn balance(ctx: &ViewContext, node_id: u64) -> Result<Decimal, Error> {
    Ok(Decimal::from_raw_units(
        settled_account(&ctx.model(), node_id)?.claimable_units,
    ))
}

fn change_weight(
    model: &ProtocolStateWriteModel<context::ProcStorage>,
    node_id: u64,
    old: Integer,
    new: Integer,
) -> Result<(), Error> {
    if old == new {
        return Ok(());
    }
    let mut account = settled_account(model, node_id)?;
    account.share_weight = sub(account.share_weight, old)?.add(new)?;
    model.set_reward_weight(sub(model.reward_weight(), old)?.add(new)?);
    model.reward_accounts().set(&node_id, account);
    Ok(())
}

fn per_host(weight: Decimal, count: u64) -> Result<Integer, Error> {
    if count == 0 {
        return Ok(Integer::default());
    }
    Ok(weight
        .to_raw_units()
        .checked_mul_add_div_rem(WEIGHT_SCALE, Integer::default(), count.into())?
        .0)
}

pub(super) fn membership_changed(
    model: &ProtocolStateWriteModel<context::ProcStorage>,
    agreement_id: &str,
    added: Option<u64>,
    removed: Option<u64>,
) -> Result<(), Error> {
    let id = agreement_id.to_string();
    let old = model.reward_weights().get(&id).unwrap_or_default();
    if let Some(node_id) = removed {
        change_weight(model, node_id, old, Integer::default())?;
    }
    let agreement = model
        .agreements()
        .get(&id)
        .expect("membership agreement exists");
    let count = model
        .memberships()
        .by_agreement_active(id.clone(), true)
        .len();
    let new = if agreement.status().load() == AgreementStatus::Active {
        per_host(agreement.storage_weight(), count)?
    } else {
        Integer::default()
    };
    if old == new {
        if let Some(node_id) = added {
            change_weight(model, node_id, Integer::default(), new)?;
        }
    } else {
        for (_, node_id) in model
            .memberships()
            .by_agreement_active(id.clone(), true)
            .keys()
        {
            let previous = if Some(node_id) == added {
                Integer::default()
            } else {
                old
            };
            change_weight(model, node_id, previous, new)?;
        }
    }
    model.reward_weights().set(&id, new);
    Ok(())
}

pub(super) fn accrue(ctx: &CoreContext) -> Result<Decimal, Error> {
    let proc = ctx.proc_context();
    let model = proc.model();
    let height = proc.block_height();
    if model
        .last_reward_height()
        .is_some_and(|last| last >= height)
    {
        return Err(Error::Message(
            "storage reward height already processed".into(),
        ));
    }
    let budget = token::storage_emission_budget()
        .ok_or(Error::Message("storage emission is not prepared".into()))?;
    let denominator = model
        .total_storage_weight()
        .to_raw_units()
        .mul(WEIGHT_SCALE)?;
    let step = budget
        .to_raw_units()
        .checked_mul_add_div_rem(INDEX_SCALE, Integer::default(), denominator)?
        .0;
    let previous = model.reward_remainder();
    let (whole, remainder) =
        step.checked_mul_add_div_rem(model.reward_weight(), previous, INDEX_SCALE)?;
    // Mint the change in ceil(total exact liability), retaining the common
    // fractional liability across participation changes. Pool overfunding stays
    // below one token atom; individual unclaimed fractions remain their owners'.
    let mut funded = whole;
    if remainder > Integer::default() {
        funded = funded.add(Integer::from(1))?;
    }
    if previous > Integer::default() {
        funded = sub(funded, Integer::from(1))?;
    }
    let amount = Decimal::from_raw_units(funded);
    token::allocate_storage_emission(ctx.core_signer(), proc.contract_signer().as_ref(), amount)?;
    model.set_reward_index(model.reward_index().add(step)?);
    model.set_reward_remainder(remainder);
    model.set_last_reward_height(Some(height));
    Ok(amount)
}
