use super::*;

pub(super) struct FileTerms {
    pub ledger_index: u64,
    pub expires_at: u64,
    pub storage_weight: Decimal,
    pub base: Decimal,
}

pub(super) fn prepare_create(
    model: &ProtocolStateModel<context::ViewStorage>,
    descriptor: &RawFileDescriptor,
    height: u64,
) -> Result<FileTerms, Error> {
    if descriptor.file_id.is_empty() {
        return Err(Error::Message("file_id cannot be empty".into()));
    }
    if descriptor.padded_len == 0 || !descriptor.padded_len.is_power_of_two() {
        return Err(Error::Message(
            "padded_len must be a positive power of 2".into(),
        ));
    }
    if model.agreements().get(&descriptor.file_id).is_some() {
        return Err(Error::Message(format!(
            "agreement already exists for file_id: {}",
            descriptor.file_id
        )));
    }
    // Validate a single root at slot zero. The real slot would trip the
    // aggregate sparsity guard for a one-file input beyond slot 1024.
    file_registry::aggregate_root(&[(descriptor.root.clone(), descriptor.padded_len, 0)])?;
    let ledger_index = model.next_ledger_index();
    let (storage_weight, base) = compute_collateral(
        descriptor.padded_len,
        ledger_index,
        model.agreements().status(AgreementStatus::Active).len(),
        model.total_storage_weight(),
    )?;
    let expires_at = height
        .checked_add(ACTIVATION_WINDOW_BLOCKS)
        .ok_or_else(|| Error::Message("activation deadline exceeds height range".into()))?;
    Ok(FileTerms {
        ledger_index,
        expires_at,
        storage_weight,
        base,
    })
}

pub(super) fn collateral_floor(base: Decimal, active_files: u64) -> Result<Decimal, Error> {
    if base == Decimal::default() {
        return Ok(base);
    }
    // Quantize the multiplier before applying it once to the distinct base sum.
    let count: Decimal = active_files.max(1).try_into()?;
    let log = count.add(2u64.try_into()?)?.log10()?.mul(LN_10.into())?;
    let premium: Decimal = PORTFOLIO_PREMIUM.try_into()?;
    base.mul(premium.div(log)?.add(1u64.try_into()?)?)
}

pub(super) enum JoinTarget<'a> {
    Existing(&'a String),
    Prospective(&'a RawFileDescriptor),
}

pub(super) struct JoinPlan {
    pub quote: JoinQuote,
    pub rejection: Option<&'static str>,
    pub generation: u64,
    pub reserved: Decimal,
    pub serving: bool,
    pub total_weight: Decimal,
}

pub(super) fn plan_join(
    model: &ProtocolStateModel<context::ViewStorage>,
    node_id: u64,
    target: JoinTarget<'_>,
    height: u64,
) -> Result<JoinPlan, Error> {
    let (file, active, activate, retained, generation) = match target {
        JoinTarget::Prospective(descriptor) => (
            prepare_create(model, descriptor, height)?,
            false,
            model.min_nodes() <= 1,
            false,
            1,
        ),
        JoinTarget::Existing(id) => {
            let file = model
                .agreements()
                .get(id)
                .ok_or_else(|| Error::Message(format!("agreement not found: {id}")))?;
            let status = file.status().load().at_height(file.expires_at(), height);
            if status == AgreementStatus::Expired {
                return Err(Error::Message("agreement activation window expired".into()));
            }
            let previous = model.memberships().get(&(id.clone(), node_id));
            if previous.as_ref().is_some_and(|entry| entry.active()) {
                return Err(Error::Message(format!(
                    "node {node_id} already in agreement {id}"
                )));
            }
            let retained = previous.as_ref().is_some_and(|m| m.collateral_reserved());
            let generation = previous
                .map_or(0, |m| m.generation())
                .checked_add(1)
                .ok_or_else(|| Error::Message("membership generation exhausted".into()))?;
            let active = status == AgreementStatus::Active;
            let activate =
                !active && replica_count(model, id) >= model.min_nodes().saturating_sub(1);
            (
                FileTerms {
                    ledger_index: file.ledger_index(),
                    expires_at: file.expires_at(),
                    storage_weight: file.storage_weight(),
                    base: file.required_collateral(),
                },
                active,
                activate,
                retained,
                generation,
            )
        }
    };
    if file.base <= Decimal::default() {
        return Err(Error::Message(
            "agreement has no collateral requirement".into(),
        ));
    }
    let current = model.reservations().get(&node_id).unwrap_or_default();
    let reserved = if retained {
        current
    } else {
        current.add(file.base)?
    };
    // A new file cannot finance its own admission, even on the threshold join.
    let count = model.active_file_counts().get(&node_id).unwrap_or_default();
    let admission_floor = collateral_floor(reserved, count)?;
    let serving = active || activate;
    let ongoing_floor = if serving {
        collateral_floor(
            reserved,
            count
                .checked_add(1)
                .ok_or_else(|| Error::Validation("active file count overflow".into()))?,
        )?
    } else {
        admission_floor
    };
    let holder: Holder = HolderRef::SignerId(node_id).try_into()?;
    let bond = staking::get_stake(&holder.to_string());
    let withdrawing = bond.as_ref().is_some_and(|b| b.withdrawal_height.is_some());
    let stake = bond.map(|b| b.stake).unwrap_or_default();
    let available_stake = if withdrawing {
        Decimal::default()
    } else {
        stake
    };
    let rejection = if stake <= Decimal::default() {
        Some("no bonded stake")
    } else if withdrawing {
        Some("withdrawal already requested")
    } else if available_stake < admission_floor {
        Some("insufficient unreserved collateral")
    } else {
        None
    };
    let total_weight = if activate {
        model.total_storage_weight().add(file.storage_weight)?
    } else {
        Decimal::default()
    };
    Ok(JoinPlan {
        quote: JoinQuote {
            height,
            ledger_index: file.ledger_index,
            expires_at: file.expires_at,
            base: file.base,
            retained,
            admission_floor,
            ongoing_floor,
            available_stake,
            allowed: rejection.is_none(),
            would_activate: activate,
        },
        rejection,
        generation,
        reserved,
        serving,
        total_weight,
    })
}

pub(super) fn plan_exit(
    model: &ProtocolStateModel<context::ViewStorage>,
    id: &str,
    node_id: u64,
    base: Decimal,
) -> Result<(), Error> {
    if replica_count(model, id) <= model.min_nodes() {
        return Err(Error::Message(
            "departure would violate minimum replication".into(),
        ));
    }
    let count = model
        .active_file_counts()
        .get(&node_id)
        .unwrap_or_default()
        .checked_sub(1)
        .ok_or_else(|| Error::Validation("active file count underflow".into()))?;
    let reserved = model.reservations().get(&node_id).unwrap_or_default();
    let after = if has_hold(model, id, node_id) {
        reserved
    } else {
        reserved.sub(base)?
    };
    let holder: Holder = HolderRef::SignerId(node_id).try_into()?;
    let stake = staking::get_stake(&holder.to_string())
        .ok_or_else(|| Error::Message("no bonded stake".into()))?
        .stake;
    // Withdrawal requests remain slashable. An exit can raise the floor even
    // when it releases a base, since the remaining files lose a discount.
    if collateral_floor(after, count)? > stake {
        return Err(Error::Message(
            "insufficient collateral after departure".into(),
        ));
    }
    Ok(())
}
