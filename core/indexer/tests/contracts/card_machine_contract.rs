use std::collections::BTreeMap;
use std::time::Duration;

use bitcoin::consensus::encode::serialize as serialize_tx;
use bitcoin::hashes::Hash;
use bitcoin::key::Secp256k1;
use bitcoin::taproot::TaprootBuilder;
use bitcoin::{TapSighashType, TxOut};
use hkdf::Hkdf;
use indexer::bitcoin_client::client::RegtestRpc;
use indexer::database::types::OpResultId;
use indexer::test_utils::{self, make_descriptor};
use indexer_types::{
    CommitSource, Inst, InstKind, Insts, Reveal, RevealOutput, RevealOutputInfo, RevealParticipant,
};
use sha2::Sha256;
use testlib::*;

interface!(
    name = "card_machine",
    path = "../../test-contracts/card-machine/wit",
);

interface!(
    name = "card_sniper",
    path = "../../test-contracts/card-sniper/wit",
);

import!(
    name = "token",
    height = 0,
    tx_index = 0,
    path = "../../native-contracts/token/wit",
);

import!(
    name = "staking",
    height = 0,
    tx_index = 0,
    path = "../../native-contracts/staking/wit",
);

import!(
    name = "filestorage",
    height = 0,
    tx_index = 0,
    path = "../../native-contracts/filestorage/wit",
);

/// The card table under test, in card-id order: (card id, weight, file id).
/// Two cards tie for the highest weight so the fallback's tie-break (smallest
/// id) is exercised.
const CARDS: [(&str, u64, &str); 4] = [
    ("a-common", 40, "card_machine_file_a"),
    ("b-common", 40, "card_machine_file_b"),
    ("rare", 15, "card_machine_file_rare"),
    ("ultra", 5, "card_machine_file_ultra"),
];
const TOTAL_WEIGHT: u64 = 100;
const FALLBACK_CARD: &str = "a-common";
const PRICE: u64 = 5;

// Kept in step with the contract by hand: the draw's HKDF salt and the host's
// block-entropy window.
const DRAW_DOMAIN: &[u8] = b"kontor/card-machine/draw/v1";
const ENTROPY_WINDOW: u64 = 144;

fn file_descriptor(file_id: &str, root_seed: u8) -> RawFileDescriptor {
    make_descriptor(
        file_id.to_string(),
        vec![root_seed; 32],
        16,
        10,
        format!("{file_id}.png"),
    )
}

fn attr(key: &str, value: &str) -> card_machine::Attribute {
    card_machine::Attribute {
        key: key.to_string(),
        value: value.to_string(),
    }
}

fn message(text: &str) -> Error {
    Error::Message(text.to_string())
}

fn price() -> Decimal {
    PRICE.try_into().unwrap()
}

/// The draw, recomputed from the specification without the contract: HKDF over
/// the reveal block's hash, then a walk of the weights in card-id order.
fn expected_card(entropy: &[u8], machine: &ContractAddress, ticket_id: &str) -> String {
    let mut info = Vec::new();
    info.extend_from_slice(&(machine.name.len() as u32).to_be_bytes());
    info.extend_from_slice(machine.name.as_bytes());
    info.extend_from_slice(&machine.height.to_be_bytes());
    info.extend_from_slice(&machine.tx_index.to_be_bytes());
    info.extend_from_slice(ticket_id.as_bytes());

    let mut seed = [0u8; 64];
    Hkdf::<Sha256>::new(Some(DRAW_DOMAIN), entropy)
        .expand(&info, &mut seed)
        .expect("64 bytes is a valid HKDF-SHA256 output length");
    let r = u128::from_be_bytes(seed[..16].try_into().unwrap()) % u128::from(TOTAL_WEIGHT);

    let mut table = CARDS.to_vec();
    table.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut upper = 0u128;
    for (card_id, weight, _) in table {
        upper += u128::from(weight);
        if r < upper {
            return card_id.to_string();
        }
    }
    unreachable!("r is below the total weight")
}

async fn bonded_identity(runtime: &mut Runtime) -> Result<Signer> {
    let signer = runtime.identity().await?;
    token::mint(runtime, &signer, 100u64.try_into()?).await??;
    staking::add_stake(runtime, &signer, 100u64.try_into()?).await??;
    Ok(signer)
}

async fn activate(runtime: &mut Runtime, nodes: &[Signer], agreement_id: &str) -> Result<()> {
    for node in nodes {
        filestorage::join_agreement(runtime, node, agreement_id).await??;
    }
    let agreement = filestorage::get_agreement(runtime, agreement_id)
        .await?
        .expect("agreement exists");
    assert_eq!(agreement.status, filestorage::AgreementStatus::Active);
    Ok(())
}

async fn token_balance(runtime: &mut Runtime, holder: &Signer) -> Result<Decimal> {
    Ok(token::balance(runtime, holder).await?.unwrap_or_default())
}

/// Every card a holder owns, read one row per page to exercise the cursor.
async fn all_balances(
    runtime: &mut Runtime,
    machine: &ContractAddress,
    holder: impl Into<HolderRef>,
) -> Result<BTreeMap<String, u64>> {
    let holder: HolderRef = holder.into();
    let mut held = BTreeMap::new();
    let mut after: Option<String> = None;
    loop {
        let page = card_machine::balances(runtime, machine, holder.clone())
            .set_after(after.as_deref())
            .fetch_with_limit(1)
            .await?;
        assert!(page.items.len() <= 1);
        for row in page.items {
            assert!(row.amount > 0, "zero balances are not listed");
            assert!(
                held.insert(row.card_id, row.amount).is_none(),
                "a card is listed once"
            );
        }
        after = page.next;
        if after.is_none() {
            return Ok(held);
        }
    }
}

/// Mine `count` blocks and wait until the node has indexed the new tip.
async fn mine_blocks(rt: &RegTester, count: u64) -> Result<u64> {
    rt.mine(count).await?;
    let tip = rt
        .bitcoin_client()
        .await
        .get_blockchain_info()
        .await?
        .blocks;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        if rt.info().await?.height >= tip {
            return Ok(tip);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("node did not reach height {tip}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Reveal a ticket whose reveal height the chain has reached. The node reports
/// a new tip slightly before the batch proposer anchors to it, so a "too early"
/// answer is retried for a short while. No block is mined in between.
async fn reveal_ready(
    runtime: &mut Runtime,
    machine: &ContractAddress,
    caller: &Signer,
    ticket_id: &str,
) -> Result<String> {
    for _ in 0..40 {
        match card_machine::reveal(runtime, machine, caller, ticket_id).await? {
            Ok(card_id) => return Ok(card_id),
            Err(Error::Message(text)) if text.starts_with("ticket cannot be revealed before") => {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(other) => bail!("reveal of {ticket_id} failed: {other:?}"),
        }
    }
    bail!("ticket {ticket_id} was still not revealable")
}

async fn block_entropy(rt: &RegTester, height: u64) -> Result<Vec<u8>> {
    let hash = rt.bitcoin_client().await.get_block_hash(height).await?;
    Ok(hash.to_byte_array().to_vec())
}

#[testlib::test(contracts_dir = "../../test-contracts")]
async fn test_card_machine_contract() -> Result<()> {
    let owner = runtime.identity().await?;
    let mallory = runtime.identity().await?;
    let buyer = runtime.identity().await?;
    let keeper = runtime.identity().await?;
    let carol = runtime.identity().await?;
    let sniper_user = runtime.identity().await?;
    let poor = runtime.identity().await?;
    let owner_ref: HolderRef = (&owner).into();
    let buyer_ref: HolderRef = (&buyer).into();
    let keeper_ref: HolderRef = (&keeper).into();
    let carol_ref: HolderRef = (&carol).into();
    let sniper_user_ref: HolderRef = (&sniper_user).into();

    let machine = runtime.publish(&owner, "card-machine").await?;
    let sniper = runtime.publish(&owner, "card-sniper").await?;
    token::mint(runtime, &buyer, 100u64.try_into()?).await??;

    // ── Fresh machine ────────────────────────────────────────────────
    assert_eq!(card_machine::owner(runtime, &machine).await?, owner_ref);
    assert!(!card_machine::is_open(runtime, &machine).await?);
    assert_eq!(card_machine::price(runtime, &machine).await?, None);
    assert_eq!(card_machine::card_count(runtime, &machine).await?, 0);
    assert_eq!(card_machine::total_weight(runtime, &machine).await?, 0);
    assert_eq!(card_machine::fallback_card(runtime, &machine).await?, None);
    assert_eq!(
        card_machine::open(runtime, &machine, &owner, price()).await?,
        Err(message("no cards to sell"))
    );

    // ── add-card ─────────────────────────────────────────────────────
    assert_eq!(
        card_machine::add_card(
            runtime,
            &machine,
            &mallory,
            "a-common",
            40,
            vec![],
            file_descriptor("card_machine_file_mallory", 9),
        )
        .await?,
        Err(message("only the owner can do this"))
    );
    assert_eq!(
        card_machine::add_card(
            runtime,
            &machine,
            &owner,
            "a-common",
            0,
            vec![],
            file_descriptor("card_machine_file_zero", 9),
        )
        .await?,
        Err(message("weight must be positive"))
    );
    assert_eq!(
        card_machine::add_card(
            runtime,
            &machine,
            &owner,
            "",
            1,
            vec![],
            file_descriptor("card_machine_file_empty", 9),
        )
        .await?,
        Err(message("card_id cannot be empty"))
    );
    assert_eq!(
        card_machine::add_card(
            runtime,
            &machine,
            &owner,
            "a-common",
            40,
            vec![attr("rarity", "common"), attr("rarity", "rare")],
            file_descriptor("card_machine_file_dup_attr", 9),
        )
        .await?,
        Err(message("duplicate attribute key"))
    );
    // None of the rejected calls left a card or an agreement behind.
    assert_eq!(card_machine::card_count(runtime, &machine).await?, 0);
    assert!(
        filestorage::get_agreement(runtime, "card_machine_file_zero")
            .await?
            .is_none()
    );

    // Added out of card-id order: the table is ordered by id, not by insertion.
    for (index, (card_id, weight, file_id)) in CARDS.iter().enumerate().rev() {
        let added = card_machine::add_card(
            runtime,
            &machine,
            &owner,
            card_id,
            *weight,
            vec![attr("name", card_id), attr("series", "genesis")],
            file_descriptor(file_id, index as u8 + 1),
        )
        .await??;
        assert_eq!(added.card_id, *card_id);
        assert_eq!(added.weight, *weight);
        assert_eq!(added.agreement_id, *file_id);
    }

    assert_eq!(
        card_machine::add_card(
            runtime,
            &machine,
            &owner,
            "rare",
            1,
            vec![],
            file_descriptor("card_machine_file_rare_again", 9),
        )
        .await?,
        Err(message("card_id already exists"))
    );
    // A new card id on a file id that is already taken: filestorage refuses the
    // agreement and the card is not stored.
    let taken_file = card_machine::add_card(
        runtime,
        &machine,
        &owner,
        "mythic",
        1,
        vec![],
        file_descriptor("card_machine_file_rare", 9),
    )
    .await?;
    assert!(matches!(taken_file, Err(Error::Message(_))));
    assert_eq!(
        card_machine::get_card(runtime, &machine, "mythic").await?,
        None
    );

    // ── Card views ───────────────────────────────────────────────────
    assert_eq!(card_machine::card_count(runtime, &machine).await?, 4);
    assert_eq!(
        card_machine::total_weight(runtime, &machine).await?,
        TOTAL_WEIGHT
    );
    let listed = card_machine::cards(runtime, &machine)
        .fetch_with_limit(100)
        .await?;
    assert_eq!(listed.next, None);
    assert_eq!(
        listed
            .items
            .iter()
            .map(|card| (
                card.card_id.as_str(),
                card.weight,
                card.agreement_id.as_str()
            ))
            .collect::<Vec<_>>(),
        CARDS.to_vec()
    );
    let first = card_machine::cards(runtime, &machine)
        .fetch_with_limit(3)
        .await?;
    assert_eq!(first.items.len(), 3);
    assert_eq!(first.next.as_deref(), Some("rare"));
    let second = card_machine::cards(runtime, &machine)
        .set_after(first.next.as_deref())
        .fetch_with_limit(3)
        .await?;
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.items[0].card_id, "ultra");
    assert_eq!(second.next, None);
    let none = card_machine::cards(runtime, &machine)
        .fetch_with_limit(0)
        .await?;
    assert!(none.items.is_empty() && none.next.is_none());

    let rare = card_machine::get_card(runtime, &machine, "rare")
        .await?
        .expect("rare exists");
    assert_eq!(rare.weight, 15);
    assert_eq!(rare.agreement_id, "card_machine_file_rare");
    let mut attributes = card_machine::get_attributes(runtime, &machine, "rare").await?;
    attributes.sort_by(|a, b| a.key.cmp(&b.key));
    assert_eq!(
        attributes,
        vec![attr("name", "rare"), attr("series", "genesis")]
    );
    assert!(
        card_machine::get_attributes(runtime, &machine, "missing")
            .await?
            .is_empty()
    );

    // ── remove-card ──────────────────────────────────────────────────
    assert_eq!(
        card_machine::remove_card(runtime, &machine, &mallory, "rare").await?,
        Err(message("only the owner can do this"))
    );
    assert_eq!(
        card_machine::remove_card(runtime, &machine, &owner, "missing").await?,
        Err(message("card not found"))
    );
    card_machine::add_card(
        runtime,
        &machine,
        &owner,
        "promo",
        7,
        vec![attr("name", "promo")],
        file_descriptor("card_machine_file_promo", 5),
    )
    .await??;
    assert_eq!(
        card_machine::total_weight(runtime, &machine).await?,
        TOTAL_WEIGHT + 7
    );
    card_machine::remove_card(runtime, &machine, &owner, "promo").await??;
    assert_eq!(
        card_machine::get_card(runtime, &machine, "promo").await?,
        None
    );
    assert!(
        card_machine::get_attributes(runtime, &machine, "promo")
            .await?
            .is_empty()
    );
    assert_eq!(card_machine::card_count(runtime, &machine).await?, 4);
    assert_eq!(
        card_machine::total_weight(runtime, &machine).await?,
        TOTAL_WEIGHT
    );
    // The removed card's file id stays taken; a new one is needed to re-add it.
    let reused_file = card_machine::add_card(
        runtime,
        &machine,
        &owner,
        "promo",
        7,
        vec![],
        file_descriptor("card_machine_file_promo", 5),
    )
    .await?;
    assert!(matches!(reused_file, Err(Error::Message(_))));
    card_machine::add_card(
        runtime,
        &machine,
        &owner,
        "promo",
        7,
        vec![],
        file_descriptor("card_machine_file_promo_2", 6),
    )
    .await??;
    card_machine::remove_card(runtime, &machine, &owner, "promo").await??;

    // ── open ─────────────────────────────────────────────────────────
    assert_eq!(
        card_machine::buy(runtime, &machine, &buyer).await?,
        Err(message("sales are not open"))
    );
    assert_eq!(
        card_machine::open(runtime, &machine, &mallory, price()).await?,
        Err(message("only the owner can do this"))
    );
    assert_eq!(
        card_machine::open(runtime, &machine, &owner, 0u64.try_into()?).await?,
        Err(message("price must be positive"))
    );
    // Every agreement is still pending. The check walks cards in id order.
    assert_eq!(
        card_machine::open(runtime, &machine, &owner, price()).await?,
        Err(message(
            "card a-common: agreement card_machine_file_a is not active"
        ))
    );

    let nodes = [
        bonded_identity(runtime).await?,
        bonded_identity(runtime).await?,
        bonded_identity(runtime).await?,
    ];
    for (_, _, file_id) in &CARDS[..3] {
        activate(runtime, &nodes, file_id).await?;
    }
    // Two of three nodes: the last agreement is still pending.
    for node in &nodes[..2] {
        filestorage::join_agreement(runtime, node, "card_machine_file_ultra").await??;
    }
    assert_eq!(
        card_machine::open(runtime, &machine, &owner, price()).await?,
        Err(message(
            "card ultra: agreement card_machine_file_ultra is not active"
        ))
    );
    assert!(!card_machine::is_open(runtime, &machine).await?);
    activate(runtime, &nodes[2..], "card_machine_file_ultra").await?;

    card_machine::open(runtime, &machine, &owner, price()).await??;
    assert!(card_machine::is_open(runtime, &machine).await?);
    assert_eq!(card_machine::price(runtime, &machine).await?, Some(price()));
    assert_eq!(
        card_machine::fallback_card(runtime, &machine).await?,
        Some(FALLBACK_CARD.to_string())
    );

    // The card table and the price are frozen.
    let frozen = message("sales are open: the card table is frozen");
    assert_eq!(
        card_machine::add_card(
            runtime,
            &machine,
            &owner,
            "late",
            1,
            vec![],
            file_descriptor("card_machine_file_late", 7),
        )
        .await?,
        Err(frozen.clone())
    );
    assert_eq!(
        card_machine::remove_card(runtime, &machine, &owner, "ultra").await?,
        Err(frozen.clone())
    );
    assert_eq!(
        card_machine::open(runtime, &machine, &owner, 1u64.try_into()?).await?,
        Err(frozen)
    );
    assert_eq!(card_machine::card_count(runtime, &machine).await?, 4);
    assert_eq!(card_machine::price(runtime, &machine).await?, Some(price()));

    // ── buy ──────────────────────────────────────────────────────────
    // On regtest the test owns block production (the auto-miner is paused), so
    // the height is stable from here until the first explicit `mine_blocks`.
    let buy_height = match runtime.reg_tester() {
        Some(rt) => Some(mine_blocks(&rt, 1).await?),
        None => None,
    };

    let owner_before = token_balance(runtime, &owner).await?;
    let buyer_before = token_balance(runtime, &buyer).await?;
    let ticket = card_machine::buy(runtime, &machine, &buyer).await??;
    let owner_after = token_balance(runtime, &owner).await?;
    let buyer_after = token_balance(runtime, &buyer).await?;
    // The owner receives exactly the price. The buyer also pays gas.
    assert_eq!(owner_after, owner_before.add(price())?);
    assert!(buyer_after <= buyer_before.sub(price())?);
    assert!(buyer_after > buyer_before.sub(price())?.sub(1u64.try_into()?)?);

    let info = card_machine::get_ticket(runtime, &machine, &ticket)
        .await?
        .expect("ticket recorded");
    assert_eq!(info.ticket_id, ticket);
    assert_eq!(info.buyer, buyer_ref);
    if let Some(height) = buy_height {
        assert_eq!(info.reveal_height, height + 1);
    }
    let reveal_height = info.reveal_height;
    assert_eq!(
        card_machine::get_ticket(runtime, &machine, "missing").await?,
        None
    );

    // A buyer who cannot pay gets no ticket and the owner gets nothing.
    token::transfer(runtime, &poor, &owner, 6u64.try_into()?).await??;
    let owner_before = token_balance(runtime, &owner).await?;
    assert_eq!(
        card_machine::buy(runtime, &machine, &poor).await?,
        Err(message("insufficient funds"))
    );
    assert_eq!(token_balance(runtime, &owner).await?, owner_before);

    // ── reveal in the block of the purchase ──────────────────────────
    let too_early = Error::Message(format!(
        "ticket cannot be revealed before height {reveal_height}"
    ));
    assert_eq!(
        card_machine::reveal(runtime, &machine, &buyer, &ticket).await?,
        Err(too_early.clone())
    );
    assert_eq!(
        card_machine::reveal(runtime, &machine, &keeper, &ticket).await?,
        Err(too_early.clone())
    );
    assert_eq!(
        card_machine::reveal(runtime, &machine, &buyer, "missing").await?,
        Err(message("ticket not found"))
    );
    assert!(
        card_machine::get_ticket(runtime, &machine, &ticket)
            .await?
            .is_some()
    );
    assert!(all_balances(runtime, &machine, &buyer).await?.is_empty());

    // ── A contract that buys and reveals in one call ─────────────────
    // Propagating the reveal's failure rolls the purchase back: no payment,
    // no ticket, no card — whichever card it asks for.
    let owner_before = token_balance(runtime, &owner).await?;
    for (wanted, _, _) in CARDS {
        assert_eq!(
            card_sniper::snipe(runtime, &sniper, &sniper_user, machine.clone(), wanted).await?,
            Err(too_early.clone())
        );
    }
    assert_eq!(token_balance(runtime, &owner).await?, owner_before);
    assert!(
        all_balances(runtime, &machine, &sniper_user)
            .await?
            .is_empty()
    );
    // Swallowing the failure keeps the purchase, but it is an ordinary ticket:
    // paid for, undecided, and no card came out of the call.
    let sniper_ticket =
        card_sniper::buy_and_try_reveal(runtime, &sniper, &sniper_user, machine.clone()).await??;
    assert_eq!(
        token_balance(runtime, &owner).await?,
        owner_before.add(price())?
    );
    let sniper_info = card_machine::get_ticket(runtime, &machine, &sniper_ticket)
        .await?
        .expect("the wrapped purchase left a ticket");
    assert_eq!(sniper_info.buyer, sniper_user_ref);
    assert_eq!(sniper_info.reveal_height, reveal_height);
    assert!(
        all_balances(runtime, &machine, &sniper_user)
            .await?
            .is_empty()
    );
    // The wrapper holds nothing either.
    assert!(
        all_balances(
            runtime,
            &machine,
            HolderRef::XOnlyPubkey("not a holder".to_string())
        )
        .await?
        .is_empty()
    );

    // ── Holding: failures that need no cards ─────────────────────────
    assert_eq!(
        card_machine::transfer(runtime, &machine, &buyer, "rare", &carol, 0).await?,
        Err(message("amount must be positive"))
    );
    assert_eq!(
        card_machine::transfer(runtime, &machine, &buyer, "rare", &carol, 1).await?,
        Err(message("insufficient balance"))
    );
    assert_eq!(
        card_machine::attach(runtime, &machine, &buyer, "rare", 0, 1).await?,
        Err(message("insufficient balance"))
    );
    assert_eq!(
        card_machine::balance(runtime, &machine, &buyer, "rare").await?,
        0
    );

    // Everything below needs later blocks. The local runtime stays at one
    // height, so it runs on regtest only.
    let Some(rt) = runtime.reg_tester() else {
        return Ok(());
    };

    // A detach with nothing attached to the spent output.
    assert_eq!(
        card_machine::detach(runtime, &machine, &buyer, "rare").await?,
        Err(message("no such card is attached to this utxo"))
    );

    // More tickets in the purchase block: six to reveal next block, one to
    // reveal on the last block of the entropy window, four to let expire.
    let mut next_block_tickets = vec![ticket.clone()];
    for _ in 0..6 {
        next_block_tickets.push(card_machine::buy(runtime, &machine, &buyer).await??);
    }
    let edge_ticket = card_machine::buy(runtime, &machine, &buyer).await??;
    let mut expiring_tickets = Vec::new();
    for _ in 0..4 {
        expiring_tickets.push(card_machine::buy(runtime, &machine, &buyer).await??);
    }
    for id in next_block_tickets
        .iter()
        .chain([&edge_ticket])
        .chain(&expiring_tickets)
    {
        let info = card_machine::get_ticket(runtime, &machine, id)
            .await?
            .expect("ticket recorded");
        assert_eq!(info.reveal_height, reveal_height);
    }

    // ── reveal one block later ───────────────────────────────────────
    assert_eq!(mine_blocks(&rt, 1).await?, reveal_height);
    let entropy = block_entropy(&rt, reveal_height).await?;

    // A third party reveals; the card goes to the buyer.
    let card = reveal_ready(runtime, &machine, &keeper, &ticket).await?;
    assert_eq!(card, expected_card(&entropy, &machine, &ticket));
    assert_eq!(
        card_machine::balance(runtime, &machine, &buyer, &card).await?,
        1
    );
    assert_eq!(
        all_balances(runtime, &machine, buyer_ref.clone()).await?,
        BTreeMap::from([(card.clone(), 1)])
    );
    assert!(
        all_balances(runtime, &machine, keeper_ref.clone())
            .await?
            .is_empty()
    );
    assert_eq!(
        card_machine::get_ticket(runtime, &machine, &ticket).await?,
        None
    );
    // A ticket is spent once.
    for caller in [&buyer, &keeper] {
        assert_eq!(
            card_machine::reveal(runtime, &machine, caller, &ticket).await?,
            Err(message("ticket not found"))
        );
    }
    assert_eq!(
        card_machine::balance(runtime, &machine, &buyer, &card).await?,
        1
    );

    // Every other ticket of that block matches the recomputation too.
    let mut held: BTreeMap<String, u64> = BTreeMap::from([(card.clone(), 1)]);
    for id in &next_block_tickets[1..] {
        let drawn = reveal_ready(runtime, &machine, &buyer, id).await?;
        assert_eq!(drawn, expected_card(&entropy, &machine, id));
        *held.entry(drawn).or_default() += 1;
    }
    assert_eq!(
        all_balances(runtime, &machine, buyer_ref.clone()).await?,
        held
    );

    let sniper_card = reveal_ready(runtime, &machine, &sniper_user, &sniper_ticket).await?;
    assert_eq!(
        sniper_card,
        expected_card(&entropy, &machine, &sniper_ticket)
    );
    assert_eq!(
        all_balances(runtime, &machine, sniper_user_ref.clone()).await?,
        BTreeMap::from([(sniper_card, 1)])
    );

    // ── transfer ─────────────────────────────────────────────────────
    let owned = held[&card];
    let moved = card_machine::transfer(runtime, &machine, &buyer, &card, &carol, 1).await??;
    assert_eq!(moved.card_id, card);
    assert_eq!(moved.src, buyer_ref);
    assert_eq!(moved.dst, carol_ref);
    assert_eq!(moved.amount, 1);
    assert_eq!(
        card_machine::balance(runtime, &machine, &buyer, &card).await?,
        owned - 1
    );
    assert_eq!(
        card_machine::balance(runtime, &machine, &carol, &card).await?,
        1
    );
    assert_eq!(
        card_machine::transfer(runtime, &machine, &carol, &card, &buyer, 2).await?,
        Err(message("insufficient balance"))
    );
    // Sending the last copy removes the row from the holder's list.
    card_machine::transfer(runtime, &machine, &carol, &card, &buyer, 1).await??;
    assert!(
        all_balances(runtime, &machine, carol_ref.clone())
            .await?
            .is_empty()
    );
    assert_eq!(
        all_balances(runtime, &machine, buyer_ref.clone()).await?,
        held
    );
    // A transfer to oneself changes nothing.
    card_machine::transfer(runtime, &machine, &buyer, &card, &buyer, owned).await??;
    assert_eq!(
        all_balances(runtime, &machine, buyer_ref.clone()).await?,
        held
    );

    // ── attach and detach ────────────────────────────────────────────
    attach_detach_round_trip(runtime, &rt, &machine, &buyer, &card).await?;
    assert_eq!(
        card_machine::balance(runtime, &machine, &buyer, &card).await?,
        owned - 1
    );
    *held.get_mut(&card).unwrap() -= 1;
    held.retain(|_, amount| *amount > 0);

    // ── Last block of the entropy window ─────────────────────────────
    // The draw is still the ticket's own: same block hash, same recomputation.
    let height = rt.info().await?.height;
    let last_draw_height = reveal_height + ENTROPY_WINDOW;
    assert!(height < last_draw_height);
    assert_eq!(
        mine_blocks(&rt, last_draw_height - height).await?,
        last_draw_height
    );
    let drawn = reveal_ready(runtime, &machine, &keeper, &edge_ticket).await?;
    assert_eq!(drawn, expected_card(&entropy, &machine, &edge_ticket));
    *held.entry(drawn).or_default() += 1;

    // ── Expired tickets ──────────────────────────────────────────────
    // One block later the reveal block has left the window. Every ticket gets
    // the fallback card, whatever its own draw would have been.
    assert_eq!(mine_blocks(&rt, 1).await?, last_draw_height + 1);
    for id in &expiring_tickets {
        assert_eq!(
            reveal_ready(runtime, &machine, &keeper, id).await?,
            FALLBACK_CARD
        );
        *held.entry(FALLBACK_CARD.to_string()).or_default() += 1;
        // No second draw: the ticket is gone.
        assert_eq!(
            card_machine::reveal(runtime, &machine, &buyer, id).await?,
            Err(message("ticket not found"))
        );
    }
    assert_eq!(
        all_balances(runtime, &machine, buyer_ref.clone()).await?,
        held
    );
    assert!(
        all_balances(runtime, &machine, keeper_ref.clone())
            .await?
            .is_empty()
    );

    Ok(())
}

/// `holder` gives one copy of `card` to a fresh identity, which attaches it to
/// an output of its own transaction and then spends that output with a detach.
/// No sponsor is involved, so the payer of the detach is the identity itself
/// and the card comes back to it.
async fn attach_detach_round_trip(
    runtime: &mut Runtime,
    rt: &RegTester,
    machine: &ContractAddress,
    holder: &Signer,
    card: &str,
) -> Result<()> {
    let secp = Secp256k1::new();
    let identity = rt.identity().await?;
    let seller_address = identity.address;
    let keypair = identity.keypair;
    let (out_point, utxo_for_output) = identity.next_funding_utxo;
    let (internal_key, _parity) = keypair.x_only_public_key();
    let seller_id = rt
        .get_signer_id(&internal_key.to_string())
        .await?
        .expect("seller signer_id");
    let seller_ref = HolderRef::SignerId(seller_id);

    card_machine::transfer(runtime, machine, holder, card, seller_ref.clone(), 1).await??;
    assert_eq!(
        card_machine::balance(runtime, machine, seller_ref.clone(), card).await?,
        1
    );

    let attach_inst = Inst {
        gas_limit: 50_000,
        kind: InstKind::Call {
            contract: machine.clone(),
            expr: card_machine::wave::attach_call_expr(card, 0, 1),
        },
    };
    let detach_inst = Inst {
        gas_limit: 50_000,
        kind: InstKind::Call {
            contract: machine.clone(),
            expr: card_machine::wave::detach_call_expr(card),
        },
    };

    // The attach reveal carries a chained envelope (output 0) committing to
    // the detach, as in native_token_attach_contract.rs.
    let reveal = Reveal::builder()
        .sat_per_vbyte(2)
        .participants(vec![
            RevealParticipant::builder()
                .x_only_public_key(internal_key.to_string())
                .commit_insts(Insts::single(attach_inst.clone()))
                .commit_source(CommitSource::build(&seller_address, [out_point]))
                .build(),
        ])
        .extra_outputs(vec![
            RevealOutput::chained_envelope(Insts::single(detach_inst.clone()), 600, internal_key),
            RevealOutput::change(&seller_address.script_pubkey()),
        ])
        .build();
    let compose_outputs = rt.compose(reveal).await?;

    let mut commit_transaction = compose_outputs.commits[0].transaction.clone();
    let mut reveal_transaction = compose_outputs.reveal.transaction.clone();
    let reveal_psbt = bitcoin::Psbt::deserialize(&hex::decode(&compose_outputs.reveal.psbt_hex)?)?;
    let (tap_script, _) = test_utils::participant_tap_script(&reveal_psbt.inputs[0])?;
    let RevealOutputInfo::ChainedEnvelope {
        tap_leaf_script, ..
    } = &compose_outputs.reveal.output_info[0]
    else {
        panic!("output 0 should be ChainedEnvelope");
    };
    let chained_tap_script = tap_leaf_script.script.clone();

    test_utils::sign_key_spend(
        &secp,
        &mut commit_transaction,
        &[TxOut {
            value: utxo_for_output.value,
            script_pubkey: seller_address.script_pubkey(),
        }],
        &keypair,
        0,
        None,
    )?;
    let taproot_spend_info = TaprootBuilder::new()
        .add_leaf(0, tap_script.clone())
        .map_err(|e| anyhow!("Failed to add leaf: {}", e))?
        .finalize(&secp, internal_key)
        .map_err(|e| anyhow!("Failed to finalize Taproot tree: {:?}", e))?;
    test_utils::sign_script_spend_with_sighash(
        &secp,
        &taproot_spend_info,
        &tap_script,
        &mut reveal_transaction,
        &[commit_transaction.output[0].clone()],
        &keypair,
        0,
        TapSighashType::AllPlusAnyoneCanPay,
    )?;
    let commit_tx_hex = hex::encode(serialize_tx(&commit_transaction));
    let reveal_tx_hex = hex::encode(serialize_tx(&reveal_transaction));
    let reveal_txid = reveal_transaction.compute_txid();

    let detach_reveal = Reveal::builder()
        .sat_per_vbyte(2)
        .participants(vec![
            RevealParticipant::builder()
                .x_only_public_key(internal_key.to_string())
                .commit_insts(Insts::single(detach_inst.clone()))
                .output(RevealOutput::change(&seller_address.script_pubkey()))
                .commit_source(CommitSource::existing(
                    bitcoin::OutPoint {
                        txid: reveal_txid,
                        vout: 0,
                    },
                    reveal_transaction.output[0].clone(),
                ))
                .build(),
        ])
        .build();
    let mut detach_transaction = rt.compose_reveal(detach_reveal).await?.transaction;
    let chained_taproot_spend_info = TaprootBuilder::new()
        .add_leaf(0, chained_tap_script.clone())
        .map_err(|e| anyhow!("Failed to add leaf: {}", e))?
        .finalize(&secp, internal_key)
        .map_err(|e| anyhow!("Failed to finalize Taproot tree: {:?}", e))?;
    test_utils::sign_script_spend_with_sighash(
        &secp,
        &chained_taproot_spend_info,
        &chained_tap_script,
        &mut detach_transaction,
        &[reveal_transaction.output[0].clone()],
        &keypair,
        0,
        TapSighashType::AllPlusAnyoneCanPay,
    )?;
    let detach_tx_hex = hex::encode(serialize_tx(&detach_transaction));
    let detach_txid = detach_transaction.compute_txid();

    let accepted = rt
        .mempool_accept_result(&[
            commit_tx_hex.clone(),
            reveal_tx_hex.clone(),
            detach_tx_hex.clone(),
        ])
        .await?;
    assert_eq!(accepted.len(), 3);
    for result in &accepted {
        assert!(result.allowed, "rejected: {:?}", result.reject_reason);
    }

    // Attach.
    let bitcoin_client = rt.bitcoin_client().await;
    bitcoin_client.send_raw_transaction(&commit_tx_hex).await?;
    bitcoin_client.send_raw_transaction(&reveal_tx_hex).await?;
    bitcoin_client
        .generate_to_address(1, &seller_address.to_string())
        .await?;
    rt.wait_for_txids(&[reveal_txid.to_string()]).await?;
    let attach_result = rt
        .kontor_client()
        .await
        .result(&OpResultId::builder().txid(reveal_txid.to_string()).build())
        .await?
        .ok_or(anyhow!("Could not find the attach result"))?;
    let attached = card_machine::wave::attach_parse_return_expr(
        &attach_result.value.expect("attach returned a value"),
    )?;
    let utxo_ref = HolderRef::Utxo(OutPoint {
        txid: reveal_txid.to_string(),
        vout: 0,
    });
    assert_eq!(attached.card_id, card);
    assert_eq!(attached.src, seller_ref);
    assert_eq!(attached.dst, utxo_ref);
    assert_eq!(attached.amount, 1);
    assert_eq!(
        card_machine::balance(runtime, machine, utxo_ref.clone(), card).await?,
        1
    );
    assert_eq!(
        card_machine::balance(runtime, machine, seller_ref.clone(), card).await?,
        0
    );
    assert_eq!(
        all_balances(runtime, machine, utxo_ref.clone()).await?,
        BTreeMap::from([(card.to_string(), 1)])
    );

    // Detach: spending the output returns the card to the payer.
    bitcoin_client.send_raw_transaction(&detach_tx_hex).await?;
    bitcoin_client
        .generate_to_address(1, &seller_address.to_string())
        .await?;
    rt.wait_for_txids(&[detach_txid.to_string()]).await?;
    let detach_result = rt
        .kontor_client()
        .await
        .result(&OpResultId::builder().txid(detach_txid.to_string()).build())
        .await?
        .ok_or(anyhow!("Could not find the detach result"))?;
    let detached = card_machine::wave::detach_parse_return_expr(
        &detach_result.value.expect("detach returned a value"),
    )?;
    assert_eq!(detached.card_id, card);
    assert_eq!(detached.src, utxo_ref);
    assert_eq!(detached.dst, seller_ref);
    assert_eq!(detached.amount, 1);
    assert_eq!(
        card_machine::balance(runtime, machine, seller_ref.clone(), card).await?,
        1
    );
    assert!(all_balances(runtime, machine, utxo_ref).await?.is_empty());

    Ok(())
}
