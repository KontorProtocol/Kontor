use super::*;

// Development rate. Calibrate against production demand before launch.
const CREATE_BPS: u128 = 30;

fn rounded_fee(base: Decimal, numerator: u128, denominator: u128) -> Result<Decimal, Error> {
    // Perform one half-up rounding in atoms, even when the product is wider
    // than Integer or the replica ratio has no finite decimal representation.
    let (units, _) = base.to_raw_units().checked_mul_add_div_rem(
        Integer::from_u128(numerator),
        Integer::from_u128(denominator / 2),
        Integer::from_u128(denominator),
    )?;
    Ok(Decimal::from_raw_units(units))
}

fn creation_fee(base: Decimal) -> Result<Decimal, Error> {
    rounded_fee(base, CREATE_BPS, 10_000)
}

fn departure_fee(base: Decimal, minimum: u64, eligible: u64) -> Result<Decimal, Error> {
    rounded_fee(
        base,
        u128::from(minimum).pow(2),
        u128::from(eligible).pow(2),
    )
}

pub(super) fn burn_fee(ctx: &ProcContext, amount: Decimal) -> Result<(), Error> {
    // The token contract rejects zero, which is valid for sub-atom fees.
    if amount != Decimal::default() {
        token::burn(ctx.signer(), amount)?;
    }
    Ok(())
}

pub(super) struct FileTerms {
    pub ledger_index: u64,
    pub expires_at: u64,
    pub storage_weight: Decimal,
    pub base: Decimal,
}

impl FileTerms {
    pub fn quote(&self, height: u64) -> Result<CreateQuote, Error> {
        Ok(CreateQuote {
            height,
            ledger_index: self.ledger_index,
            expires_at: self.expires_at,
            storage_weight: self.storage_weight,
            base: self.base,
            burn: creation_fee(self.base)?,
        })
    }
}

// Mirror kontor-crypto-core 0.2 FileMetadata::validate, with V1's stricter
// minimum. A mismatch would admit an agreement no host could ever prove.
fn validate_descriptor(file: &RawFileDescriptor) -> Result<(), Error> {
    if file.file_id.is_empty() {
        return Err(Error::Message("file_id cannot be empty".into()));
    }
    if file.object_id.is_empty() || file.filename.is_empty() {
        return Err(Error::Validation(
            "object_id and filename cannot be empty".into(),
        ));
    }
    if file.file_id.len() > 1024 || file.object_id.len() > 1024 || file.filename.len() > 1024 {
        return Err(Error::Validation(
            "file_id, object_id and filename must each fit in 1024 bytes".into(),
        ));
    }
    if file.nonce.len() > 4096 {
        return Err(Error::Validation("nonce exceeds 4096 bytes".into()));
    }
    if !(1024..=104_857_600).contains(&file.original_size) {
        return Err(Error::Validation(
            "original_size must be 1024 to 104857600 bytes".into(),
        ));
    }
    // Each codeword holds 231 data symbols of 31 bytes and 24 parity symbols.
    let expected = file
        .original_size
        .div_ceil(31)
        .div_ceil(231)
        .checked_mul(255)
        .and_then(u64::checked_next_power_of_two)
        .ok_or_else(|| Error::Validation("file geometry overflow".into()))?;
    if file.padded_len != expected {
        return Err(Error::Validation(
            "padded_len does not match original_size".into(),
        ));
    }
    Ok(())
}

pub(super) fn prepare_create(
    model: &ProtocolStateModel<context::ViewStorage>,
    descriptor: &RawFileDescriptor,
    height: u64,
) -> Result<FileTerms, Error> {
    validate_descriptor(descriptor)?;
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
    let stake = bond.as_ref().map(|b| b.stake).unwrap_or_default();
    let pending = bond.and_then(|b| b.pending).map(|r| r.kind);
    let withdrawing = matches!(pending, Some(staking::WithdrawalKind::Full));
    // Reserve the partial request for new admissions only. The whole
    // bond remains available for penalties and voluntary exit checks.
    let available_stake = match pending {
        Some(staking::WithdrawalKind::Full) => Decimal::default(),
        Some(staking::WithdrawalKind::Partial(amount)) => stake.sub(stake.min(amount))?,
        None => stake,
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

pub(super) struct ExitPlan {
    pub quote: LeaveQuote,
    pub serving: bool,
}

impl LeaveBlocker {
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::Pending => "pending agreement holds membership until expiry",
            Self::Replication => "departure would violate minimum replication",
            Self::Collateral => "insufficient collateral after departure",
        }
    }
}

pub(super) fn plan_exit(
    model: &ProtocolStateModel<context::ViewStorage>,
    id: &String,
    node_id: u64,
    height: u64,
) -> Result<ExitPlan, Error> {
    let file = model
        .agreements()
        .get(id)
        .ok_or_else(|| Error::Message(format!("agreement not found: {id}")))?;
    if !model
        .memberships()
        .get(&(id.clone(), node_id))
        .is_some_and(|m| m.active())
    {
        return Err(Error::Message(format!(
            "node {node_id} not in agreement {id}"
        )));
    }
    let status = file.status().load().at_height(file.expires_at(), height);
    let serving = status == AgreementStatus::Active;
    let before = replica_count(model, id);
    let after = before
        .checked_sub(1)
        .ok_or_else(|| Error::Validation("replica count underflow".into()))?;
    let count = model
        .active_file_counts()
        .get(&node_id)
        .unwrap_or_default()
        .checked_sub(u64::from(serving))
        .ok_or_else(|| Error::Validation("active file count underflow".into()))?;
    let reserved = model.reservations().get(&node_id).unwrap_or_default();
    let retained = has_hold(model, id, node_id);
    let base = file.required_collateral();
    let floor = collateral_floor(
        if retained {
            reserved
        } else {
            reserved.sub(base)?
        },
        count,
    )?;
    let holder: Holder = HolderRef::SignerId(node_id).try_into()?;
    let stake = staking::get_stake(&holder.to_string())
        .map(|b| b.stake)
        .unwrap_or_default();
    let minimum = model.min_nodes();
    // A lost discount can outweigh the released base. An expired pending
    // membership never earned a discount, so even a short host may release it.
    let blocked = match status {
        AgreementStatus::Pending => Some(LeaveBlocker::Pending),
        AgreementStatus::Active if after < minimum => Some(LeaveBlocker::Replication),
        AgreementStatus::Active if floor > stake => Some(LeaveBlocker::Collateral),
        _ => None,
    };
    let burn = if serving && blocked.is_none() {
        departure_fee(base, minimum, before)?
    } else {
        Decimal::default()
    };
    Ok(ExitPlan {
        serving,
        quote: LeaveQuote {
            height,
            eligible_before: before,
            eligible_after: after,
            retained,
            ongoing_floor: floor,
            stake,
            burn,
            blocked,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::{Decimal, Integer, creation_fee, departure_fee};

    fn atoms(value: u128) -> Decimal {
        Decimal::from_raw_units(Integer::from_u128(value))
    }

    #[test]
    fn fee_rounding_uses_a_single_half_up_step() {
        for (base, fee) in [(166, 0), (167, 1), (1500, 5)] {
            assert_eq!(creation_fee(atoms(base)).unwrap(), atoms(fee));
        }
        assert_eq!(departure_fee(atoms(8), 3, 4).unwrap(), atoms(5));
        for base in [1, 7, 9, 12345678901234567890] {
            for count in [5u64, 7, 19, 1025] {
                let divisor = u128::from(count).pow(2);
                let product = base * 9;
                let expected = product / divisor + u128::from(2 * (product % divisor) >= divisor);
                assert_eq!(
                    departure_fee(atoms(base), 3, count).unwrap(),
                    atoms(expected)
                );
            }
        }
        // For a base of N atoms, (N-1)^2 / N rounds to N-2.
        let n = u64::MAX;
        assert_eq!(
            departure_fee(atoms(n.into()), n - 1, n).unwrap(),
            atoms((n - 2).into())
        );
    }
}
