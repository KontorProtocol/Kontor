use anyhow::{Context, Result};
use indexer_types::{BlockRow, deserialize};
use kontor_crypto::api::prepare_file;
use stdlib::KeyPath;

use super::address;
use super::api::{self, ChallengeStatus};
use crate::database::queries::insert_block;
use crate::protocol::v1::types::field_element_to_bytes;
use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::numerics::{add_decimal, div_decimal, mul_decimal, sub_decimal};
use crate::runtime::staking::api as staking;
use crate::runtime::token::api as token;
use crate::runtime::wit::Signer;
use crate::runtime::wit::kontor::built_in::context::HolderRef;
use crate::runtime::{Decimal, Error, RawFileDescriptor, Runtime};
use crate::test_utils::{
    LUCKY_HASH_50000, lucky_hash, make_descriptor, new_mock_block_hash,
    por_single_file_proof_bytes, test_runtime, valid_seed_field,
};

const OTHER_FILES: usize = 64;

pub(crate) fn pending_floor(base: Decimal) -> Result<Decimal> {
    Ok(mul_decimal(base, Decimal::from("28.307176798805121818"))?)
}

pub(crate) async fn at_height(runtime: &mut Runtime, height: u64) -> Result<()> {
    insert_block(
        &runtime.get_storage_conn(),
        BlockRow::builder()
            .height(height)
            .hash(new_mock_block_hash(height as u32))
            .relevant(true)
            .build(),
    )
    .await?;
    runtime.set_context(height, None, None, None).await;
    Ok(())
}

pub(crate) struct StorageFixture {
    pub hosts: Vec<(u64, Signer)>,
    pub agreements: Vec<String>,
    pub requirements: Vec<Decimal>,
}

// The private binding has no public WIT accessor. Field 22 is ProtocolState.challenge_generations.
async fn challenge_generation(runtime: &Runtime, challenge: &str) -> Result<Option<u64>> {
    let contract = runtime
        .storage
        .contract_id(&address())
        .await?
        .context("missing filestorage")?;
    let path = KeyPath::new().push_interned(22).push(challenge);
    runtime
        .storage
        .get(u64::MAX, contract, &path)
        .await?
        .map(|bytes| deserialize(&bytes))
        .transpose()
}

#[tokio::test]
async fn challenges_keep_their_enrollment_across_rejoin_settlement_and_rollback() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let pubkeys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 1, &pubkeys).await?;
    fixture.join(&mut runtime, Decimal::from("1000")).await?;
    let (id, signer) = &fixture.hosts[0];
    let file = &fixture.agreements[0];
    let core = Signer::Core(Box::new(Signer::Nobody));
    let old = fixture.challenge(&mut runtime, 0, 0).await?;
    assert_eq!(challenge_generation(&runtime, &old).await?, Some(1));
    for depart_again in [false, true] {
        runtime.storage.savepoint().await?;
        api::leave_agreement(&mut runtime, signer, file).await??;
        api::join_agreement(&mut runtime, signer, file).await??;
        at_height(&mut runtime, 2016).await?;
        assert_eq!(api::expire_challenges(&mut runtime, &core, 2016).await?, 1);
        assert_eq!(challenge_generation(&runtime, &old).await?, Some(1));
        let duplicate = api::create_challenge_for_agreement(
            &mut runtime,
            signer,
            file,
            *id,
            0,
            valid_seed_field(1).bytes.to_vec(),
        )
        .await?;
        assert_eq!(
            duplicate.unwrap_err(),
            Error::Message("challenge already issued".into())
        );
        let new = fixture.challenge(&mut runtime, 0, 2016).await?;
        assert_eq!(challenge_generation(&runtime, &new).await?, Some(2));
        if depart_again {
            api::leave_agreement(&mut runtime, signer, file).await??;
        }
        api::settle_expired_challenges(&mut runtime, &core).await??;
        assert_eq!(challenge_generation(&runtime, &old).await?, None);
        assert_eq!(challenge_generation(&runtime, &new).await?, Some(2));
        assert_eq!(
            api::is_node_in_agreement(&mut runtime, file, *id).await?,
            !depart_again
        );
        assert_eq!(
            api::get_node_reservation(&mut runtime, *id).await?,
            fixture.requirements[0]
        );
        if depart_again {
            at_height(&mut runtime, 4032).await?;
            assert_eq!(api::expire_challenges(&mut runtime, &core, 4032).await?, 1);
            api::settle_expired_challenges(&mut runtime, &core).await??;
            assert_eq!(challenge_generation(&runtime, &new).await?, None);
            assert_eq!(
                api::get_node_reservation(&mut runtime, *id).await?,
                Decimal::default()
            );
        }
        runtime.storage.rollback().await?;
        runtime.set_context(0, None, None, None).await;
        assert_eq!(challenge_generation(&runtime, &old).await?, Some(1));
        assert_eq!(challenge_generation(&runtime, &new).await?, None);
    }
    Ok(())
}

#[tokio::test]
async fn block_draw_records_the_selected_enrollment_and_preserves_an_existing_id() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let pubkeys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 1, &pubkeys).await?;
    fixture.join(&mut runtime, Decimal::from("1000")).await?;
    let file = &fixture.agreements[0];
    for (_, host) in &fixture.hosts {
        api::leave_agreement(&mut runtime, host, file).await??;
        api::join_agreement(&mut runtime, host, file).await??;
    }
    let core = Signer::Core(Box::new(Signer::Nobody));
    let hash = lucky_hash(LUCKY_HASH_50000);
    at_height(&mut runtime, 50000).await?;
    let draws =
        api::generate_challenges_for_block(&mut runtime, &core, 50000, hash.to_vec()).await?;
    let [draw] = draws.as_slice() else {
        panic!("expected a single challenge")
    };
    assert_eq!(
        challenge_generation(&runtime, &draw.challenge_id).await?,
        Some(2)
    );
    at_height(&mut runtime, draw.deadline_height).await?;
    assert_eq!(
        api::expire_challenges(&mut runtime, &core, draw.deadline_height).await?,
        1
    );
    let repeated =
        api::generate_challenges_for_block(&mut runtime, &core, 50000, hash.to_vec()).await?;
    assert!(repeated.is_empty());
    assert_eq!(
        api::get_challenge(&mut runtime, &draw.challenge_id)
            .await?
            .unwrap()
            .status,
        ChallengeStatus::Expired
    );
    assert_eq!(
        challenge_generation(&runtime, &draw.challenge_id).await?,
        Some(2)
    );
    Ok(())
}

#[tokio::test]
async fn proofs_are_inclusive_and_every_due_challenge_expires_at_the_deadline() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let pubkeys: Vec<_> = (0..3).map(|_| random_x_only_pubkey()).collect();
    let mut fixture = StorageFixture::new(&mut runtime, 0, &pubkeys).await?;
    let mut nonce = [0u8; 32];
    nonce[..9].copy_from_slice(b"file2.txt");
    let (_, metadata) = prepare_file(b"Second file with different content", "file2.txt", &nonce)?;
    let descriptor = RawFileDescriptor {
        file_id: metadata.file_id,
        object_id: metadata.object_id,
        nonce: metadata.nonce,
        root: field_element_to_bytes(&metadata.root).to_vec(),
        padded_len: metadata.padded_len as u64,
        original_size: metadata.original_size as u64,
        filename: metadata.filename,
    };
    let target = api::create_agreement(&mut runtime, &fixture.hosts[0].1, descriptor)
        .await??
        .agreement_id;
    fixture.agreements.push(target.clone());
    for i in 0..OTHER_FILES {
        let id = api::create_agreement(
            &mut runtime,
            &fixture.hosts[0].1,
            make_descriptor(
                format!("backlog-{i}"),
                vec![1; 32],
                16,
                100,
                "backlog.txt".into(),
            ),
        )
        .await??
        .agreement_id;
        fixture.agreements.push(id);
    }
    fixture.join(&mut runtime, Decimal::from("3000")).await?;
    let (node, signer) = &fixture.hosts[0];
    let challenge = api::create_challenge_for_agreement(
        &mut runtime,
        signer,
        &target,
        *node,
        20000,
        valid_seed_field(99).bytes.to_vec(),
    )
    .await??;
    for agreement in &fixture.agreements[1..] {
        api::create_challenge_for_agreement(
            &mut runtime,
            &fixture.hosts[1].1,
            agreement,
            fixture.hosts[1].0,
            19999,
            valid_seed_field(1).bytes.to_vec(),
        )
        .await??;
    }
    let count = api::get_s_chal(&mut runtime).await? as usize;
    let proof = por_single_file_proof_bytes(*node, count)?;
    let core = Signer::Core(Box::new(Signer::Nobody));
    for height in [challenge.deadline_height - 1, challenge.deadline_height] {
        at_height(&mut runtime, height).await?;
        runtime.storage.savepoint().await?;
        assert_eq!(
            api::verify_proof(
                &mut runtime,
                signer,
                proof.clone(),
                vec![challenge.challenge_id.as_str()]
            )
            .await??
            .verified_count,
            1
        );
        assert_eq!(
            challenge_generation(&runtime, &challenge.challenge_id).await?,
            None
        );
        runtime.storage.rollback().await?;
        assert_eq!(
            challenge_generation(&runtime, &challenge.challenge_id).await?,
            Some(1)
        );
    }
    // Independently reject a late proof even if the lifecycle hook hasn't run.
    runtime.storage.savepoint().await?;
    at_height(&mut runtime, challenge.deadline_height + 1).await?;
    let reservation = api::get_node_reservation(&mut runtime, *node).await?;
    assert_eq!(
        api::verify_proof(
            &mut runtime,
            signer,
            proof,
            vec![challenge.challenge_id.as_str()]
        )
        .await?,
        Err(Error::Message(format!(
            "Challenge {} deadline has passed",
            challenge.challenge_id
        )))
    );
    assert_eq!(
        api::get_challenge(&mut runtime, &challenge.challenge_id)
            .await?
            .unwrap()
            .status,
        ChallengeStatus::Active
    );
    assert_eq!(
        api::get_node_reservation(&mut runtime, *node).await?,
        reservation
    );
    runtime.storage.rollback().await?;
    runtime
        .set_context(challenge.deadline_height, None, None, None)
        .await;
    assert_eq!(
        api::expire_challenges(&mut runtime, &core, challenge.deadline_height).await?,
        fixture.agreements.len() as u64
    );
    assert!(api::get_active_challenges(&mut runtime).await?.is_empty());
    api::settle_expired_challenges(&mut runtime, &core).await??;
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core).await??,
        0
    );
    assert_eq!(
        api::get_challenge(&mut runtime, &challenge.challenge_id)
            .await?
            .unwrap()
            .status,
        ChallengeStatus::Settled
    );
    let requirement = api::get_agreement(&mut runtime, &target)
        .await?
        .unwrap()
        .required_collateral;
    assert_eq!(
        staking::get_stake(&mut runtime, &node.to_string())
            .await?
            .unwrap()
            .stake,
        sub_decimal(
            Decimal::from("3000"),
            mul_decimal(requirement, Decimal::from("30"))?
        )?
    );
    Ok(())
}

impl StorageFixture {
    pub(crate) async fn new(
        runtime: &mut Runtime,
        files: usize,
        pubkeys: &[String],
    ) -> Result<Self> {
        let core = Signer::Core(Box::new(Signer::Nobody));
        let mut hosts = Vec::new();
        for pubkey in pubkeys {
            let identity = runtime.get_or_create_identity(pubkey).await?;
            let id = identity.signer_id();
            let signer = Signer::Id(identity);
            token::issue_to(
                runtime,
                &core,
                HolderRef::from(&signer),
                Decimal::from("100000"),
            )
            .await??;
            hosts.push((id, signer));
        }
        let mut agreements = Vec::new();
        let mut requirements = Vec::new();
        for i in 0..files {
            let id = api::create_agreement(
                runtime,
                &hosts[0].1,
                make_descriptor(
                    format!("penalty-{i}"),
                    vec![1; 32],
                    16,
                    100,
                    "file.txt".into(),
                ),
            )
            .await??
            .agreement_id;
            requirements.push(
                api::get_agreement(runtime, &id)
                    .await?
                    .unwrap()
                    .required_collateral,
            );
            agreements.push(id);
        }
        Ok(Self {
            hosts,
            agreements,
            requirements,
        })
    }

    pub(crate) async fn reduce_bond(&self, runtime: &mut Runtime, to: Decimal) -> Result<()> {
        let node = self.hosts[0].0;
        let stake = staking::get_stake(runtime, &node.to_string())
            .await?
            .unwrap()
            .stake;
        let core = Signer::Core(Box::new(Signer::Nobody));
        staking::slash(runtime, &core, node, sub_decimal(stake, to)?).await??;
        Ok(())
    }

    pub(crate) async fn join(&self, runtime: &mut Runtime, bond: Decimal) -> Result<()> {
        for (_, signer) in &self.hosts {
            staking::add_stake(runtime, signer, bond).await??;
            for id in &self.agreements {
                api::join_agreement(runtime, signer, id).await??;
            }
        }
        Ok(())
    }

    pub(crate) async fn challenge(
        &self,
        runtime: &mut Runtime,
        file: usize,
        height: u64,
    ) -> Result<String> {
        Ok(api::create_challenge_for_agreement(
            runtime,
            &self.hosts[0].1,
            &self.agreements[file],
            self.hosts[0].0,
            height,
            valid_seed_field(1).bytes.to_vec(),
        )
        .await??
        .challenge_id)
    }
}

#[tokio::test]
async fn a_partial_slash_ejects_only_the_missed_file_and_preserves_a_new_challenge() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let pubkeys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 2, &pubkeys).await?;
    let penalty = mul_decimal(fixture.requirements[0], Decimal::from("30"))?;
    let remainder = div_decimal(fixture.requirements[0], Decimal::from("2"))?;
    fixture.join(&mut runtime, Decimal::from("1000")).await?;
    fixture
        .reduce_bond(&mut runtime, add_decimal(penalty, remainder)?)
        .await?;
    let core = Signer::Core(Box::new(Signer::Nobody));
    let (id, signer) = &fixture.hosts[0];
    let old = fixture.challenge(&mut runtime, 0, 0).await?;
    api::expire_challenges(&mut runtime, &core, 2016).await?;
    let (survivor, peer) = &fixture.hosts[1];
    let new = api::create_challenge_for_agreement(
        &mut runtime,
        peer,
        &fixture.agreements[0],
        *survivor,
        2016,
        valid_seed_field(2).bytes.to_vec(),
    )
    .await??
    .challenge_id;
    let reserved = api::get_node_reservation(&mut runtime, *id).await?;
    let supply = token::total_supply(&mut runtime).await?;
    let previous = runtime.start_usage();
    assert!(
        api::settle_expired_challenges(&mut runtime, signer)
            .await
            .is_err()
    );
    let usage = runtime.finish_usage(previous)?;
    let after_rejection = token::total_supply(&mut runtime).await?;
    assert_eq!(
        sub_decimal(supply, after_rejection)?,
        runtime.pricing.execution_fee(
            usage
                .user_fuel
                .div_ceil(runtime.gas_to_fuel_multiplier)
                .max(1)
        )?
    );
    let supply = after_rejection;
    at_height(&mut runtime, 2016).await?;
    runtime.storage.savepoint().await?;
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core).await??,
        1
    );
    assert_eq!(
        api::get_challenge(&mut runtime, &old)
            .await?
            .unwrap()
            .status,
        ChallengeStatus::Settled
    );
    assert_eq!(
        api::get_agreement(&mut runtime, &fixture.agreements[0])
            .await?
            .unwrap()
            .active_challenge,
        Some(new.clone())
    );
    assert_eq!(
        staking::get_stake(&mut runtime, &id.to_string())
            .await?
            .unwrap()
            .stake,
        remainder
    );
    assert_eq!(
        sub_decimal(supply, token::total_supply(&mut runtime).await?)?,
        penalty
    );
    assert_eq!(
        api::get_node_reservation(&mut runtime, *id).await?,
        fixture.requirements[1]
    );
    assert!(fixture.requirements[1] > remainder);
    assert!(!api::is_node_in_agreement(&mut runtime, &fixture.agreements[0], *id).await?);
    assert!(api::is_node_in_agreement(&mut runtime, &fixture.agreements[1], *id).await?);
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core).await??,
        0
    );
    assert_eq!(
        api::join_agreement(&mut runtime, signer, &fixture.agreements[0]).await?,
        Err(Error::Message("insufficient unreserved collateral".into()))
    );
    staking::add_stake(
        &mut runtime,
        signer,
        sub_decimal(pending_floor(reserved)?, remainder)?,
    )
    .await??;
    api::join_agreement(&mut runtime, signer, &fixture.agreements[0]).await??;
    assert_eq!(
        api::get_node_reservation(&mut runtime, *id).await?,
        reserved
    );
    runtime.storage.rollback().await?;
    assert_eq!(
        api::get_challenge(&mut runtime, &old)
            .await?
            .unwrap()
            .status,
        ChallengeStatus::Expired
    );
    assert_eq!(token::total_supply(&mut runtime).await?, supply);
    Ok(())
}

#[tokio::test]
async fn an_old_miss_can_exhaust_a_rejoined_host_and_release_a_departed_files_hold() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let keys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let fixture = StorageFixture::new(&mut runtime, 2, &keys).await?;
    let bond = add_decimal(fixture.requirements[0], fixture.requirements[1])?;
    fixture.join(&mut runtime, Decimal::from("1000")).await?;
    let (node, signer) = &fixture.hosts[0];
    let [rejoined, departed] = fixture.agreements.as_slice() else {
        unreachable!()
    };
    let old = fixture.challenge(&mut runtime, 0, 0).await?;
    let future = fixture.challenge(&mut runtime, 1, 1).await?;
    api::leave_agreement(&mut runtime, signer, rejoined).await??;
    api::join_agreement(&mut runtime, signer, rejoined).await??;
    api::leave_agreement(&mut runtime, signer, departed).await??;
    fixture.reduce_bond(&mut runtime, bond).await?;
    assert_eq!(api::get_node_reservation(&mut runtime, *node).await?, bond);
    let core = Signer::Core(Box::new(Signer::Nobody));
    at_height(&mut runtime, 2016).await?;
    assert_eq!(api::expire_challenges(&mut runtime, &core, 2016).await?, 1);
    let before = token::total_supply(&mut runtime).await?;
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core).await??,
        1
    );
    assert_eq!(
        sub_decimal(before, token::total_supply(&mut runtime).await?)?,
        bond
    );
    assert!(!api::is_node_in_agreement(&mut runtime, rejoined, *node).await?);
    assert!(!api::has_storage_obligations(&mut runtime, *node).await?);
    assert_eq!(
        api::get_node_reservation(&mut runtime, *node).await?,
        Decimal::default()
    );
    for id in [old, future] {
        assert_eq!(challenge_generation(&runtime, &id).await?, None);
        assert_eq!(
            api::get_challenge(&mut runtime, &id).await?.unwrap().status,
            ChallengeStatus::Settled
        );
    }
    at_height(&mut runtime, 2017).await?;
    staking::add_stake(&mut runtime, signer, pending_floor(bond)?).await??;
    api::join_agreement(&mut runtime, signer, departed).await??;
    assert_eq!(api::expire_challenges(&mut runtime, &core, 2017).await?, 0);
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core).await??,
        0
    );
    assert_eq!(
        api::get_node_reservation(&mut runtime, *node).await?,
        fixture.requirements[1]
    );
    Ok(())
}

#[tokio::test]
async fn exhaustion_removes_every_membership_and_writes_off_outstanding_obligations() -> Result<()>
{
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let pubkeys: Vec<_> = (0..4).map(|_| random_x_only_pubkey()).collect();
    let last_file = OTHER_FILES + 7;
    let fixture = StorageFixture::new(&mut runtime, last_file + 1, &pubkeys).await?;
    let mut bond = Decimal::default();
    for requirement in &fixture.requirements {
        bond = add_decimal(bond, *requirement)?;
    }
    fixture.join(&mut runtime, Decimal::from("3000")).await?;
    let mut challenges = Vec::new();
    let missed_files = 8;
    for file in 0..missed_files {
        challenges.push(fixture.challenge(&mut runtime, file, 0).await?);
    }
    let future = fixture.challenge(&mut runtime, missed_files, 2000).await?;
    let (id, signer) = &fixture.hosts[0];
    let core = Signer::Core(Box::new(Signer::Nobody));
    at_height(&mut runtime, 2016).await?;
    runtime.storage.savepoint().await?;
    // Include an enrollment still inside its activation window.
    let pending = api::create_agreement(
        &mut runtime,
        signer,
        make_descriptor(
            "zz-pending".into(),
            vec![1; 32],
            16,
            100,
            "pending.txt".into(),
        ),
    )
    .await??
    .agreement_id;
    let required = api::get_agreement(&mut runtime, &pending)
        .await?
        .unwrap()
        .required_collateral;
    api::join_agreement(&mut runtime, signer, &pending).await??;
    api::join_agreement(&mut runtime, &fixture.hosts[2].1, &pending).await??;
    fixture
        .reduce_bond(&mut runtime, add_decimal(bond, required)?)
        .await?;
    api::expire_challenges(&mut runtime, &core, 2016).await?;
    let before = token::total_supply(&mut runtime).await?;
    // The pending enrollment adds enough bond for four full penalties.
    // The fifth collects the remainder and closes all other obligations.
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core).await??,
        5
    );
    assert_eq!(
        sub_decimal(before, token::total_supply(&mut runtime).await?)?,
        add_decimal(bond, required)?
    );
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core).await??,
        0
    );
    assert!(!api::has_storage_obligations(&mut runtime, *id).await?);
    assert_eq!(
        staking::get_stake(&mut runtime, &id.to_string())
            .await?
            .unwrap()
            .stake,
        Decimal::default()
    );
    assert!(!api::is_node_in_agreement(&mut runtime, &pending, *id).await?);
    assert!(
        !api::join_agreement(&mut runtime, &fixture.hosts[3].1, &pending)
            .await??
            .activated
    );

    assert!(!api::is_node_in_agreement(&mut runtime, &fixture.agreements[last_file], *id).await?);
    let other = api::create_challenge_for_agreement(
        &mut runtime,
        &fixture.hosts[1].1,
        &fixture.agreements[last_file],
        fixture.hosts[1].0,
        0,
        valid_seed_field(2).bytes.to_vec(),
    )
    .await??;
    assert_eq!(
        api::leave_agreement(
            &mut runtime,
            &fixture.hosts[1].1,
            &fixture.agreements[last_file]
        )
        .await?,
        Err(Error::Message(
            "departure would violate minimum replication".into()
        ))
    );
    let replacement = StorageFixture::new(&mut runtime, 0, &[random_x_only_pubkey()]).await?;
    let replacement = &replacement.hosts[0].1;
    let replacement_bond = add_decimal(required, fixture.requirements[last_file])?;
    staking::add_stake(&mut runtime, replacement, pending_floor(replacement_bond)?).await??;
    assert!(
        api::join_agreement(&mut runtime, replacement, &pending)
            .await??
            .activated
    );
    assert!(
        !api::join_agreement(&mut runtime, replacement, &fixture.agreements[last_file])
            .await??
            .activated
    );
    api::leave_agreement(
        &mut runtime,
        &fixture.hosts[1].1,
        &fixture.agreements[last_file],
    )
    .await??;
    assert_eq!(
        api::get_node_reservation(&mut runtime, fixture.hosts[1].0).await?,
        bond
    );
    api::expire_challenges(&mut runtime, &core, 2016).await?;
    assert!(api::settle_expired_challenges(&mut runtime, &core).await?? > 0);
    assert_eq!(
        api::get_challenge(&mut runtime, &other.challenge_id)
            .await?
            .unwrap()
            .status,
        ChallengeStatus::Settled
    );
    assert_eq!(
        api::get_node_reservation(&mut runtime, fixture.hosts[1].0).await?,
        sub_decimal(bond, fixture.requirements[last_file])?
    );
    assert_eq!(
        staking::get_stake(&mut runtime, &fixture.hosts[1].0.to_string())
            .await?
            .unwrap()
            .stake,
        sub_decimal(
            Decimal::from("3000"),
            mul_decimal(fixture.requirements[last_file], Decimal::from("30"))?
        )?
    );
    assert!(!api::has_storage_obligations(&mut runtime, *id).await?);
    assert_eq!(
        api::get_node_reservation(&mut runtime, *id).await?,
        Decimal::default()
    );
    for challenge in challenges.iter().chain([&future]) {
        assert_eq!(challenge_generation(&runtime, challenge).await?, None);
        assert_eq!(
            api::get_challenge(&mut runtime, challenge)
                .await?
                .unwrap()
                .status,
            ChallengeStatus::Settled
        );
    }
    for (index, agreement) in fixture.agreements.iter().enumerate() {
        assert!(!api::is_node_in_agreement(&mut runtime, agreement, *id).await?);
        assert_eq!(
            api::is_node_in_agreement(&mut runtime, agreement, fixture.hosts[1].0).await?,
            index != last_file
        );
    }
    staking::add_stake(&mut runtime, signer, Decimal::from("100")).await??;
    assert_eq!(
        api::settle_expired_challenges(&mut runtime, &core).await??,
        0
    );
    assert_eq!(
        staking::get_stake(&mut runtime, &id.to_string())
            .await?
            .unwrap()
            .stake,
        Decimal::from("100")
    );
    api::join_agreement(&mut runtime, signer, &fixture.agreements[0]).await??;
    assert_eq!(
        api::get_node_reservation(&mut runtime, *id).await?,
        fixture.requirements[0]
    );
    runtime.storage.rollback().await?;
    assert_eq!(api::get_node_reservation(&mut runtime, *id).await?, bond);
    assert_eq!(challenge_generation(&runtime, &future).await?, Some(1));
    assert_eq!(
        api::get_challenge(&mut runtime, &future)
            .await?
            .unwrap()
            .status,
        ChallengeStatus::Active
    );
    Ok(())
}
