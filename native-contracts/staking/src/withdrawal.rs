use super::*;

fn exposure(holder: &Holder) -> Result<(Decimal, Option<WithdrawalBlocker>), Error> {
    // The host resolves public keys to canonical signer IDs. Only those IDs
    // can join storage agreements. Never turn a failed call into a zero floor.
    let HolderRef::SignerId(id) = holder.as_ref() else {
        return Ok((Decimal::default(), None));
    };
    let portfolio = filestorage::get_host_portfolio(id)?;
    let blocker = if portfolio.active_files > 0 {
        Some(WithdrawalBlocker::ActiveService)
    } else if portfolio.memberships > 0 {
        Some(WithdrawalBlocker::InactiveMembership)
    } else if filestorage::has_storage_obligations(id) {
        Some(WithdrawalBlocker::StorageHold)
    } else {
        None
    };
    Ok((portfolio.storage_collateral_required, blocker))
}

fn surplus(stake: Decimal, required: Decimal) -> Result<Decimal, Error> {
    stake.sub(stake.min(required))
}

pub(super) fn begin(ctx: &ProcContext, kind: WithdrawalKind) -> Result<StakeInfo, Error> {
    let holder: Holder = (&ctx.signer()).into();
    let entry = ctx
        .model()
        .accounts()
        .get(&holder)
        .ok_or_else(|| Error::Message("no bonded stake".into()))?;
    if entry.status().load() != ValidatorStatus::Inactive {
        return Err(Error::Message("leave validation before unstaking".into()));
    }
    if entry.pending().is_some() {
        return Err(Error::Message("withdrawal already requested".into()));
    }
    let stake = entry.stake();
    if stake <= Decimal::default() {
        return Err(Error::Message("no bonded stake".into()));
    }
    if let WithdrawalKind::Partial(amount) = kind {
        if amount <= Decimal::default() {
            return Err(Error::Message("amount must be positive".into()));
        }
        if amount > surplus(stake, exposure(&holder)?.0)? {
            return Err(Error::Message("withdrawal exceeds available stake".into()));
        }
    }
    let matures_at = ctx
        .block_height()
        .checked_add(WITHDRAWAL_DELAY)
        .ok_or_else(|| Error::Message("withdrawal height overflow".into()))?;
    entry.set_pending(Some(WithdrawalRequest { kind, matures_at }));
    Ok(make_stake_info(&entry))
}

pub(super) fn status(
    holder: &Holder,
    entry: &StakeAccountModel<context::ViewStorage>,
    height: u64,
) -> Result<WithdrawalStatus, Error> {
    let StakeInfo {
        stake: bonded,
        pending,
    } = make_stake_info(entry);
    let (required_to_remain, full_blocker) = exposure(holder)?;
    let surplus = surplus(bonded, required_to_remain)?;
    let mut blocker = (entry.status().load() != ValidatorStatus::Inactive)
        .then_some(WithdrawalBlocker::Validation);
    let mut remaining_blocks = 0;
    let mut estimated_payout = None;
    let state = if let Some(request) = &pending {
        remaining_blocks = request.matures_at.saturating_sub(height);
        // A full exit must clear *all* obligations, including pending
        // memberships and challenges retained after a departure.
        let projected = match request.kind {
            WithdrawalKind::Full => {
                blocker = blocker.or(full_blocker);
                bonded
            }
            WithdrawalKind::Partial(amount) => amount.min(surplus),
        };
        estimated_payout = blocker.is_none().then_some(projected);
        if remaining_blocks > 0 {
            WithdrawalState::Unbonding
        } else if blocker.is_some() {
            WithdrawalState::Blocked
        } else {
            WithdrawalState::Ready
        }
    } else if bonded > Decimal::default() {
        WithdrawalState::Bonded
    } else {
        WithdrawalState::Unbonded
    };
    Ok(WithdrawalStatus {
        height,
        state,
        bonded,
        required_to_remain,
        surplus,
        pending,
        remaining_blocks,
        estimated_payout,
        blocker,
    })
}

pub(super) fn settle(ctx: &ProcContext) -> Result<WithdrawalReceipt, Error> {
    let holder: Holder = (&ctx.signer()).into();
    let entry = ctx
        .model()
        .accounts()
        .get(&holder)
        .ok_or_else(|| Error::Message("no bonded stake".into()))?;
    let status = status(&holder, &entry, ctx.block_height())?;
    let request = status
        .pending
        .ok_or_else(|| Error::Message("withdrawal not requested".into()))?;
    if status.remaining_blocks > 0 {
        return Err(Error::Message("withdrawal delay has not elapsed".into()));
    }
    let paid = status
        .estimated_payout
        .ok_or_else(|| Error::Message("unresolved storage obligations".into()))?;
    let requested = match request.kind {
        WithdrawalKind::Full => status.bonded,
        WithdrawalKind::Partial(amount) => amount,
    };
    let outcome = if paid == Decimal::default() {
        PayoutOutcome::Zero
    } else if paid < requested {
        PayoutOutcome::Partial
    } else {
        PayoutOutcome::Full
    };
    entry.set_stake(status.bonded.sub(paid)?);
    entry.set_pending(None);
    // Zero closes the request too. The token contract rejects zero transfers.
    if paid > Decimal::default() {
        token::transfer(ctx.contract_signer(), holder.as_ref(), paid)?;
    }
    Ok(WithdrawalReceipt {
        request,
        requested,
        paid,
        bonded_before: status.bonded,
        required_to_remain: status.required_to_remain,
        outcome,
        limit: (paid < requested).then_some(PayoutLimit::AvailableStake),
    })
}
