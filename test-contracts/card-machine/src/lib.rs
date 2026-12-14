#![no_std]
contract!(name = "card-machine");

use alloc::collections::BTreeSet;
use core::ops::Bound;
use stdlib::*;

import!(
    name = "filestorage",
    height = 0,
    tx_index = 0,
    path = "../../native-contracts/filestorage/wit",
);

import!(
    name = "token",
    mod_name = "native_token",
    height = 0,
    tx_index = 0,
    path = "../../native-contracts/token/wit",
);

// Bounds `open` (one agreement lookup per card) and the draw (one weight read
// per card).
const MAX_CARDS: u64 = 256;
const MAX_CARD_ID_LEN_BYTES: usize = 64;
const MAX_ATTRIBUTES: usize = 32;
const MAX_ATTR_KEY_LEN_BYTES: usize = 64;
const MAX_ATTR_VALUE_LEN_BYTES: usize = 2048;
const MAX_LIST_LIMIT: u64 = 100;

// A ticket bought at height `h` is decided by block `h + REVEAL_DELAY`. It must
// be at least 1: the entropy of the block being executed is readable during
// execution, so a draw from it could be predicted inside the buying call.
const REVEAL_DELAY: u64 = 1;

// Mirrors the host's BLOCK_ENTROPY_WINDOW (core/indexer/src/runtime/storage.rs),
// which contracts cannot read: `block_entropy(h)` is `none` once the executing
// height exceeds `h + 144`. If the host window ever shrinks below this value,
// tickets in the gap fail to reveal instead of falling back; if it grows, they
// fall back early. Neither grants a second draw.
const ENTROPY_WINDOW: u64 = 144;

// HKDF salt. Separates this contract's draws from any other use of the same
// block entropy.
const DRAW_DOMAIN: &[u8] = b"kontor/card-machine/draw/v1";

#[derive(Clone, Storage)]
struct Card {
    pub weight: u64,
    pub agreement_id: String,
    pub attributes: Map<String, String>,
}

#[derive(Clone, Storage)]
struct Ticket {
    pub buyer: Holder,
    pub reveal_height: u64,
}

// No `Default`: `Holder` has none, so `init` builds the root explicitly.
#[derive(Clone, StorageRoot)]
struct MachineStorage {
    pub owner: Holder,
    pub open: bool,
    /// Meaningful only once `open` is set.
    pub price: Decimal,
    /// Iterated in card-id order by the draw. Frozen once `open` is set.
    pub cards: Map<String, Card>,
    pub card_count: u64,
    /// Sum of every card's weight.
    pub total_weight: u64,
    /// The card an expired ticket yields: highest weight, then smallest id.
    /// Computed once in `open`, when the table freezes.
    pub fallback_card: String,
    /// Keyed by (holder, card id), so one holder's cards are a contiguous
    /// range. Rows are removed when they reach zero.
    pub balances: Map<(Holder, String), u64>,
    pub tickets: Map<String, Ticket>,
}

type Model = MachineStorageWriteModel<context::ProcStorage>;

fn message(text: &str) -> Error {
    Error::Message(text.to_string())
}

fn utxo_holder(out_point: context::OutPoint) -> Holder {
    Holder::from_ref(&HolderRef::Utxo(out_point)).unwrap()
}

fn require_owner(ctx: &ProcContext, model: &Model) -> Result<(), Error> {
    let signer: Holder = (&ctx.signer()).into();
    if signer != model.owner() {
        return Err(message("only the owner can do this"));
    }
    Ok(())
}

fn require_closed(model: &Model) -> Result<(), Error> {
    if model.open() {
        return Err(message("sales are open: the card table is frozen"));
    }
    Ok(())
}

fn validate_card(card_id: &str, weight: u64, attributes: &[Attribute]) -> Result<(), Error> {
    if card_id.is_empty() {
        return Err(message("card_id cannot be empty"));
    }
    if card_id.len() > MAX_CARD_ID_LEN_BYTES {
        return Err(message("card_id is too long"));
    }
    if weight == 0 {
        return Err(message("weight must be positive"));
    }
    if attributes.len() > MAX_ATTRIBUTES {
        return Err(message("too many attributes"));
    }
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
    for attr in attributes {
        if attr.key.is_empty() {
            return Err(message("attribute key cannot be empty"));
        }
        if attr.key.len() > MAX_ATTR_KEY_LEN_BYTES {
            return Err(message("attribute key is too long"));
        }
        if attr.value.len() > MAX_ATTR_VALUE_LEN_BYTES {
            return Err(message("attribute value is too long"));
        }
        if !seen_keys.insert(attr.key.as_str()) {
            return Err(message("duplicate attribute key"));
        }
    }
    Ok(())
}

/// HKDF `info` for one draw: this contract's address, then the ticket id. The
/// name is length-prefixed so the encoding is unambiguous; the ticket id is the
/// last field and needs no prefix.
fn draw_info(address: &foreign::ContractAddress, ticket_id: &str) -> Vec<u8> {
    let name = address.name.as_bytes();
    let mut info = Vec::with_capacity(4 + name.len() + 8 + 4 + ticket_id.len());
    info.extend_from_slice(&(name.len() as u32).to_be_bytes());
    info.extend_from_slice(name);
    info.extend_from_slice(&address.height.to_be_bytes());
    info.extend_from_slice(&address.tx_index.to_be_bytes());
    info.extend_from_slice(ticket_id.as_bytes());
    info
}

/// The card a ticket yields given its block's entropy. A pure function of the
/// ticket id, the entropy and the frozen card table: it reads no mutable state,
/// so it returns the same card on every call and for every caller.
fn draw(
    ctx: &ProcContext,
    model: &Model,
    entropy: &[u8],
    ticket_id: &str,
) -> Result<String, Error> {
    let info = draw_info(&ctx.contract().address(), ticket_id);
    let seed = crypto::hkdf_derive(entropy, DRAW_DOMAIN, &info);
    let head: [u8; 16] = seed
        .get(..16)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| message("draw seed is too short"))?;
    // `open` guarantees at least one card, each with a positive weight.
    let total = model.total_weight();
    let r = (u128::from_be_bytes(head) % u128::from(total)) as u64;

    let cards = model.cards();
    let mut upper: u64 = 0;
    for card_id in cards.keys() {
        let weight = cards
            .get(&card_id)
            .map(|card| card.weight())
            .unwrap_or_default();
        // Cannot overflow: the running sum never exceeds `total`.
        upper += weight;
        if r < upper {
            return Ok(card_id);
        }
    }
    Err(message("card table does not match its total weight"))
}

fn move_cards(
    model: &Model,
    card_id: String,
    src: Holder,
    dst: Holder,
    amount: u64,
) -> Result<CardTransfer, Error> {
    if amount == 0 {
        return Err(message("amount must be positive"));
    }
    let balances = model.balances();
    let src_key = (src.clone(), card_id.clone());
    let src_amount = balances.get(&src_key).unwrap_or_default();
    if src_amount < amount {
        return Err(message("insufficient balance"));
    }
    // Debit before reading the destination so a self-transfer nets to zero.
    if src_amount == amount {
        balances.remove(&src_key);
    } else {
        balances.set(&src_key, src_amount - amount);
    }
    credit(model, &dst, &card_id, amount)?;
    Ok(CardTransfer {
        card_id,
        src: src.as_ref(),
        dst: dst.as_ref(),
        amount,
    })
}

fn credit(model: &Model, holder: &Holder, card_id: &str, amount: u64) -> Result<(), Error> {
    let balances = model.balances();
    let key = (holder.clone(), card_id.to_string());
    let balance = balances
        .get(&key)
        .unwrap_or_default()
        .checked_add(amount)
        .ok_or_else(|| Error::Overflow("card balance overflow".to_string()))?;
    balances.set(&key, balance);
    Ok(())
}

fn page_limit(limit: Option<u64>) -> usize {
    limit.unwrap_or(MAX_LIST_LIMIT).min(MAX_LIST_LIMIT) as usize
}

/// Keeps `limit` rows of a `limit + 1` lookahead and derives the next cursor.
fn finish_page<T>(
    mut rows: Vec<T>,
    limit: usize,
    key: impl Fn(&T) -> String,
) -> (Vec<T>, Option<String>) {
    let next = if rows.len() > limit {
        rows.truncate(limit);
        rows.last().map(key)
    } else {
        None
    };
    (rows, next)
}

impl Guest for CardMachine {
    fn init(ctx: &ProcContext) -> Contract {
        MachineStorage {
            owner: (&ctx.signer()).into(),
            open: false,
            price: Decimal::default(),
            cards: Map::default(),
            card_count: 0,
            total_weight: 0,
            fallback_card: String::new(),
            balances: Map::default(),
            tickets: Map::default(),
        }
        .init(ctx);
        ctx.contract()
    }

    fn add_card(
        ctx: &ProcContext,
        card_id: String,
        weight: u64,
        attributes: Vec<Attribute>,
        file_descriptor: RawFileDescriptor,
    ) -> Result<CardInfo, Error> {
        let model = ctx.model();
        require_owner(ctx, &model)?;
        require_closed(&model)?;
        validate_card(&card_id, weight, &attributes)?;
        if model.cards().get(&card_id).is_some() {
            return Err(message("card_id already exists"));
        }
        let card_count = model.card_count();
        if card_count >= MAX_CARDS {
            return Err(message("too many cards"));
        }
        let total_weight = model
            .total_weight()
            .checked_add(weight)
            .ok_or_else(|| Error::Overflow("total weight overflow".to_string()))?;

        // One agreement per card. A rejected descriptor (taken file id, bad
        // root) fails the whole call, so no card is stored without its file.
        let agreement_id =
            filestorage::create_agreement(ctx.signer(), file_descriptor)?.agreement_id;

        let attributes: Vec<(String, String)> = attributes
            .into_iter()
            .map(|attr| (attr.key, attr.value))
            .collect();
        model.cards().set(
            &card_id,
            Card {
                weight,
                agreement_id: agreement_id.clone(),
                attributes: Map::new(&attributes),
            },
        );
        model.set_card_count(card_count + 1);
        model.set_total_weight(total_weight);

        Ok(CardInfo {
            card_id,
            weight,
            agreement_id,
        })
    }

    fn remove_card(ctx: &ProcContext, card_id: String) -> Result<(), Error> {
        let model = ctx.model();
        require_owner(ctx, &model)?;
        require_closed(&model)?;
        let weight = model
            .cards()
            .get(&card_id)
            .map(|card| card.weight())
            .ok_or_else(|| message("card not found"))?;
        model.cards().remove(&card_id);
        model.set_card_count(model.card_count() - 1);
        model.set_total_weight(model.total_weight() - weight);
        Ok(())
    }

    fn open(ctx: &ProcContext, price: Decimal) -> Result<(), Error> {
        let model = ctx.model();
        require_owner(ctx, &model)?;
        require_closed(&model)?;
        // The native token rejects non-positive transfers, so such a price
        // would make every `buy` fail.
        if price <= Decimal::default() {
            return Err(message("price must be positive"));
        }
        if model.card_count() == 0 {
            return Err(message("no cards to sell"));
        }

        let cards = model.cards();
        // Keys arrive in ascending card-id order, so a strict `>` keeps the
        // smallest id among equal weights.
        let mut fallback: Option<(String, u64)> = None;
        for card_id in cards.keys() {
            let card = cards
                .get(&card_id)
                .ok_or_else(|| message("card table changed during open"))?;
            let agreement_id = card.agreement_id();
            let active = filestorage::get_agreement(&agreement_id)
                .is_some_and(|agreement| agreement.status == filestorage::AgreementStatus::Active);
            if !active {
                return Err(Error::Message(format!(
                    "card {card_id}: agreement {agreement_id} is not active"
                )));
            }
            let weight = card.weight();
            if fallback.as_ref().is_none_or(|(_, best)| weight > *best) {
                fallback = Some((card_id, weight));
            }
        }
        let (fallback_card, _) = fallback.ok_or_else(|| message("no cards to sell"))?;

        model.set_fallback_card(fallback_card);
        model.set_price(price);
        model.set_open(true);
        Ok(())
    }

    fn buy(ctx: &ProcContext) -> Result<String, Error> {
        let model = ctx.model();
        if !model.open() {
            return Err(message("sales are not open"));
        }
        let buyer: Holder = (&ctx.signer()).into();
        native_token::transfer(ctx.signer(), model.owner().as_ref(), model.price())?;

        // No draw here. This call can be wrapped by a contract that inspects
        // the result and returns an error to roll it back, so the card must not
        // be knowable until a later block.
        let reveal_height = ctx
            .block_height()
            .checked_add(REVEAL_DELAY)
            .ok_or_else(|| Error::Overflow("reveal height overflow".to_string()))?;
        // Ids are 64 bits derived from the transaction id, which the buyer
        // picks. Refuse a collision instead of overwriting someone's ticket.
        let ticket_id = ctx.generate_id();
        if model.tickets().get(&ticket_id).is_some() {
            return Err(message("ticket id collision, buy again"));
        }
        model.tickets().set(
            &ticket_id,
            Ticket {
                buyer,
                reveal_height,
            },
        );
        Ok(ticket_id)
    }

    fn reveal(ctx: &ProcContext, ticket_id: String) -> Result<String, Error> {
        let model = ctx.model();
        let ticket = model
            .tickets()
            .get(&ticket_id)
            .ok_or_else(|| message("ticket not found"))?;
        let reveal_height = ticket.reveal_height();
        let height = ctx.block_height();
        if height < reveal_height {
            return Err(Error::Message(format!(
                "ticket cannot be revealed before height {reveal_height}"
            )));
        }

        // Fall back only when the heights prove the entropy is gone. Inside the
        // window a missing value is an error and the ticket stays, so a ticket
        // never gets a draw from anything but its own block.
        let card_id = if height - reveal_height > ENTROPY_WINDOW {
            model.fallback_card()
        } else {
            let entropy = crypto::block_entropy(reveal_height)
                .ok_or_else(|| message("block entropy is unavailable"))?;
            draw(ctx, &model, &entropy, &ticket_id)?
        };

        credit(&model, &ticket.buyer(), &card_id, 1)?;
        model.tickets().remove(&ticket_id);
        Ok(card_id)
    }

    fn transfer(
        ctx: &ProcContext,
        card_id: String,
        dst: HolderRef,
        amount: u64,
    ) -> Result<CardTransfer, Error> {
        let src: Holder = (&ctx.signer()).into();
        move_cards(&ctx.model(), card_id, src, dst.try_into()?, amount)
    }

    fn attach(
        ctx: &ProcContext,
        card_id: String,
        vout: u32,
        amount: u64,
    ) -> Result<CardTransfer, Error> {
        let out_point = context::OutPoint {
            txid: ctx.transaction().id(),
            vout,
        };
        let src: Holder = (&ctx.signer()).into();
        move_cards(&ctx.model(), card_id, src, utxo_holder(out_point), amount)
    }

    fn detach(ctx: &ProcContext, card_id: String) -> Result<CardTransfer, Error> {
        // The recipient is `ctx.payer()`, as in the native token: the sponsor's
        // signer on a sponsored spend (a sale), otherwise the signer of this
        // input (the holder taking the cards back).
        let model = ctx.model();
        let src = utxo_holder(ctx.transaction().out_point());
        let amount = model
            .balances()
            .get(&(src.clone(), card_id.clone()))
            .ok_or_else(|| message("no such card is attached to this utxo"))?;
        move_cards(&model, card_id, src, ctx.payer(), amount)
    }

    fn owner(ctx: &ViewContext) -> HolderRef {
        ctx.model().owner().as_ref()
    }

    fn is_open(ctx: &ViewContext) -> bool {
        ctx.model().open()
    }

    fn price(ctx: &ViewContext) -> Option<Decimal> {
        let model = ctx.model();
        model.open().then(|| model.price())
    }

    fn card_count(ctx: &ViewContext) -> u64 {
        ctx.model().card_count()
    }

    fn total_weight(ctx: &ViewContext) -> u64 {
        ctx.model().total_weight()
    }

    fn fallback_card(ctx: &ViewContext) -> Option<String> {
        let model = ctx.model();
        model.open().then(|| model.fallback_card())
    }

    fn get_card(ctx: &ViewContext, card_id: String) -> Option<CardInfo> {
        ctx.model().cards().get(&card_id).map(|card| CardInfo {
            card_id: card_id.clone(),
            weight: card.weight(),
            agreement_id: card.agreement_id(),
        })
    }

    fn get_attributes(ctx: &ViewContext, card_id: String) -> Vec<Attribute> {
        let Some(card) = ctx.model().cards().get(&card_id) else {
            return Vec::new();
        };
        card.attributes()
            .entries()
            .map(|(key, value)| Attribute { key, value })
            .collect()
    }

    fn cards(ctx: &ViewContext, pagination: CursorRequest) -> CardPage {
        let CursorRequest { after, limit } = pagination;
        let limit = page_limit(limit);
        if limit == 0 {
            return CardPage {
                items: Vec::new(),
                next: None,
            };
        }
        let cards = ctx.model().cards();
        let bounds = (
            after.map(Bound::Excluded).unwrap_or(Bound::Unbounded),
            Bound::Unbounded,
        );
        let rows: Vec<CardInfo> = cards
            .range(bounds)
            .keys()
            .take(limit + 1)
            .filter_map(|card_id| {
                let card = cards.get(&card_id)?;
                Some(CardInfo {
                    weight: card.weight(),
                    agreement_id: card.agreement_id(),
                    card_id,
                })
            })
            .collect();
        let (items, next) = finish_page(rows, limit, |card| card.card_id.clone());
        CardPage { items, next }
    }

    fn balance(ctx: &ViewContext, holder: HolderRef, card_id: String) -> u64 {
        let Ok(holder): Result<Holder, _> = holder.try_into() else {
            return 0;
        };
        ctx.model()
            .balances()
            .get(&(holder, card_id))
            .unwrap_or_default()
    }

    fn balances(ctx: &ViewContext, holder: HolderRef, pagination: CursorRequest) -> BalancePage {
        let CursorRequest { after, limit } = pagination;
        let limit = page_limit(limit);
        let empty = BalancePage {
            items: Vec::new(),
            next: None,
        };
        let Ok(holder): Result<Holder, _> = holder.try_into() else {
            return empty;
        };
        if limit == 0 {
            return empty;
        }
        // Card ids are never empty, so (holder, "") sorts before all of this
        // holder's rows. The scan stops at the first row of another holder.
        let lower = match after {
            Some(card_id) => Bound::Excluded((holder.clone(), card_id)),
            None => Bound::Included((holder.clone(), String::new())),
        };
        let rows: Vec<CardBalance> = ctx
            .model()
            .balances()
            .range((lower, Bound::Unbounded))
            .entries()
            .take_while(|((row_holder, _), _)| *row_holder == holder)
            .take(limit + 1)
            .map(|((_, card_id), amount)| CardBalance { card_id, amount })
            .collect();
        let (items, next) = finish_page(rows, limit, |row| row.card_id.clone());
        BalancePage { items, next }
    }

    fn get_ticket(ctx: &ViewContext, ticket_id: String) -> Option<TicketInfo> {
        ctx.model()
            .tickets()
            .get(&ticket_id)
            .map(|ticket| TicketInfo {
                ticket_id: ticket_id.clone(),
                buyer: ticket.buyer().as_ref(),
                reveal_height: ticket.reveal_height(),
            })
    }
}
