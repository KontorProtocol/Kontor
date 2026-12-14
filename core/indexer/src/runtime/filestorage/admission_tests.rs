use anyhow::Result;
use ff::PrimeField;
use kontor_crypto::api::{Challenge, FieldElement, FileMetadata};
use kontor_crypto::config::{PRACTICAL_MAX_FILES, PublicIOLayout};
use kontor_crypto::poseidon::{calculate_root_commitment, domain_tags, poseidon_hash_tagged};
use kontor_crypto::utils::derive_index_unbiased;
use kontor_crypto::{field_from_uniform_bytes, tree_depth_from_metadata};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::fee_tests::paid;
use super::settlement_tests::StorageFixture;
use super::{address, api};
use crate::protocol::v1::types::{field_element_to_bytes, validate_root};
use crate::reg_tester::random_x_only_pubkey;
use crate::runtime::nft;
use crate::runtime::wit::FileDescriptor;
use crate::runtime::{Error, RawFileDescriptor, TransactionContext};
use crate::test_utils::{prepare_por_file, test_runtime, valid_seed_field};

#[derive(Deserialize)]
struct Vectors {
    prepared: Prepared,
    sizes: Vec<Size>,
    fields: Vec<Field>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Prepared {
    data_byte: u8,
    original_size: u64,
    padded_len: u64,
    filename: String,
    file_id: String,
    object_id: String,
    nonce_hex: String,
    root_hex: String,
    seed_hex: String,
    block_height: u64,
    num_challenges: u64,
    prover_id: u64,
    challenge_id: String,
    field_modulus: String,
    public_inputs: Vec<String>,
    first_leaf: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Size {
    original_size: u64,
    padded_len: u64,
    valid: bool,
}

#[derive(Deserialize)]
struct Field {
    field: String,
    bytes: usize,
    valid: bool,
}

fn first_sample(challenge: &Challenge) -> (Vec<String>, usize) {
    // Independently expand the single challenge's ID using the pinned V1 domains.
    let a = Sha256::new()
        .chain_update(b"kontor.challenge_set.initial_state.v1")
        .chain_update(1u64.to_le_bytes())
        .chain_update(challenge.id().0)
        .finalize();
    let b = Sha256::new()
        .chain_update(b"kontor.challenge_set.initial_state.v1.expand")
        .chain_update(a)
        .finalize();
    let mut uniform = [0; 64];
    uniform[..32].copy_from_slice(&a);
    uniform[32..].copy_from_slice(&b);
    let state = field_from_uniform_bytes(&uniform);
    let metadata = &challenge.file_metadata;
    let depth = tree_depth_from_metadata(metadata);
    let commitment = calculate_root_commitment(metadata.root, FieldElement::from(depth as u64));
    let input = PublicIOLayout::new(1)
        .build_z0_primary(
            metadata.root,
            state,
            &[0],
            &[depth],
            &[challenge.seed],
            &[commitment],
        )
        .iter()
        .map(|value| hex::encode(value.to_repr()))
        .collect();
    let hash = poseidon_hash_tagged(domain_tags::challenge(), challenge.seed, state);
    (input, derive_index_unbiased(hash, metadata.padded_len))
}

fn prepared_file(v: Prepared) -> Result<RawFileDescriptor> {
    let (_, meta) = prepare_por_file(&vec![v.data_byte; v.original_size as usize], &v.filename);
    assert_eq!(meta.file_id, v.file_id);
    assert_eq!(meta.object_id, v.object_id);
    assert_eq!(meta.filename, v.filename);
    assert_eq!(meta.original_size as u64, v.original_size);
    assert_eq!(meta.padded_len as u64, v.padded_len);
    let root = field_element_to_bytes(&meta.root).to_vec();
    assert_eq!(hex::encode(&root), v.root_hex);
    assert_eq!(hex::encode(&meta.nonce), v.nonce_hex);
    let file = RawFileDescriptor {
        file_id: meta.file_id,
        object_id: meta.object_id,
        filename: meta.filename,
        nonce: meta.nonce,
        root,
        original_size: v.original_size,
        padded_len: v.padded_len,
    };
    let seed = valid_seed_field(99).bytes;
    assert_eq!(hex::encode(seed), v.seed_hex);
    let challenge = FileDescriptor::try_from_raw(file.clone())?.build_challenge(
        v.block_height,
        v.num_challenges,
        &seed,
        v.prover_id,
    )?;
    challenge.validate()?;
    assert_eq!(hex::encode(challenge.id().0), v.challenge_id);
    assert_eq!(FieldElement::MODULUS, v.field_modulus);
    assert_eq!(first_sample(&challenge), (v.public_inputs, v.first_leaf));
    Ok(file)
}

fn verifier_accepts(file: &RawFileDescriptor) -> bool {
    let Ok((_, root)) = validate_root(&file.root) else {
        return false;
    };
    FileMetadata {
        file_id: file.file_id.clone(),
        object_id: file.object_id.clone(),
        filename: file.filename.clone(),
        nonce: file.nonce.clone(),
        original_size: file.original_size as usize,
        padded_len: file.padded_len as usize,
        root,
    }
    .validate()
    .is_ok()
}

#[tokio::test]
async fn admission_matches_verifier_plus_protocol_minimum() -> Result<()> {
    let vectors: Vectors = serde_json::from_str(include_str!("admission-vectors.json"))?;
    let file = prepared_file(vectors.prepared)?;
    let mut cases = Vec::new();
    for v in vectors.sizes.into_iter().chain([
        Size {
            original_size: u64::MAX,
            padded_len: 256,
            valid: false,
        },
        Size {
            original_size: 1024,
            padded_len: u64::MAX,
            valid: false,
        },
    ]) {
        let mut d = file.clone();
        d.original_size = v.original_size;
        d.padded_len = v.padded_len;
        cases.push((
            format!("size {} padded {}", v.original_size, v.padded_len),
            d,
            v.valid,
        ));
    }
    for v in vectors.fields {
        let mut d = file.clone();
        let text = format!("{}{}", "é".repeat(v.bytes / 2), "x".repeat(v.bytes % 2));
        match v.field.as_str() {
            "fileId" => d.file_id = text,
            "objectId" => d.object_id = text,
            "filename" => d.filename = text,
            "nonce" => d.nonce = vec![0; v.bytes],
            "root" => d.root = vec![0xff; v.bytes],
            field => panic!("unknown field {field}"),
        }
        cases.push((format!("{} {} bytes", v.field, v.bytes), d, v.valid));
    }
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let fixture = StorageFixture::new(&mut runtime, 0, &[random_x_only_pubkey()]).await?;
    let (node, signer) = &fixture.hosts[0];
    runtime
        .set_context(1, Some(TransactionContext::builder().build()), None, None)
        .await;
    let start = api::agreement_count(&mut runtime).await?;
    for (name, d, valid) in cases {
        assert_eq!(
            verifier_accepts(&d) && d.original_size >= 1024,
            valid,
            "{name}"
        );
        runtime.storage.savepoint().await?;
        let create = api::quote_create(&mut runtime, d.clone()).await?;
        let both = api::quote_create_and_join(&mut runtime, *node, d.clone()).await?;
        assert_eq!(create.is_ok(), valid, "create quote {name}: {create:?}");
        assert_eq!(both.is_ok(), valid, "combined quote {name}: {both:?}");
        if valid {
            let terms = create?;
            assert_eq!(terms.ledger_index, start);
            assert_eq!(terms.base, both?.base);
            let agreement = api::create_agreement(&mut runtime, signer, d.clone()).await??;
            assert_eq!(agreement.agreement_id, d.file_id);
            assert_eq!(api::agreement_count(&mut runtime).await?, start + 1);
        } else {
            let direct = api::wave::create_agreement_call_expr(d.clone());
            let nested = nft::api::wave::mint_call_expr("invalid", vec![], d.clone());
            paid(
                &mut runtime,
                signer,
                signer,
                &address(),
                &direct,
                100_000,
                None,
            )
            .await?;
            paid(
                &mut runtime,
                signer,
                signer,
                &nft::address(),
                &nested,
                100_000,
                None,
            )
            .await?;
            assert!(nft::api::get_info(&mut runtime, "invalid").await?.is_none());
            assert!(
                api::get_agreement(&mut runtime, &d.file_id)
                    .await?
                    .is_none()
            );
            assert_eq!(api::agreement_count(&mut runtime).await?, start);
            assert_eq!(
                api::quote_create(&mut runtime, file.clone())
                    .await??
                    .ledger_index,
                start
            );
        }
        runtime.storage.rollback().await?;
    }
    Ok(())
}

#[tokio::test]
async fn proof_file_ceiling_and_duplicates_are_checked_before_decoding() -> Result<()> {
    let (mut runtime, _dir, _name) = test_runtime().await?;
    let fixture = StorageFixture::new(&mut runtime, 0, &[random_x_only_pubkey()]).await?;
    let signer = &fixture.hosts[0].1;
    let ids: Vec<_> = (0..=PRACTICAL_MAX_FILES).map(|i| i.to_string()).collect();
    let mut batch: Vec<_> = ids.iter().map(String::as_str).collect();
    let error = api::verify_proof(&mut runtime, signer, vec![0], batch.clone())
        .await?
        .unwrap_err();
    assert_eq!(error, Error::Validation("proof exceeds 1024 files".into()));
    batch.pop();
    let error = api::verify_proof(&mut runtime, signer, vec![0], batch)
        .await?
        .unwrap_err();
    assert!(
        matches!(error, Error::Validation(ref message) if message.starts_with("Failed to deserialize proof")),
        "{error:?}"
    );
    let error = api::verify_proof(&mut runtime, signer, vec![0], vec!["a", "b", "a"])
        .await?
        .unwrap_err();
    assert_eq!(error, Error::Validation("duplicate challenge id".into()));
    Ok(())
}
