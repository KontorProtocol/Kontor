#![no_std]
contract!(name = "card-sniper");

use stdlib::*;

interface!(name = "card_machine", path = "../card-machine/wit");

#[derive(Clone, Default, StorageRoot)]
struct SniperStorage {
    pub attempts: u64,
}

impl Guest for CardSniper {
    fn init(ctx: &ProcContext) -> Contract {
        SniperStorage::default().init(ctx);
        ctx.contract()
    }

    fn snipe(ctx: &ProcContext, machine: ContractAddress, wanted: String) -> Result<String, Error> {
        let ticket_id = card_machine::buy(&machine, ctx.signer())?;
        let card_id = card_machine::reveal(&machine, ctx.signer(), &ticket_id)?;
        if card_id != wanted {
            return Err(Error::Message("not the wanted card".to_string()));
        }
        Ok(card_id)
    }

    fn buy_and_try_reveal(ctx: &ProcContext, machine: ContractAddress) -> Result<String, Error> {
        let ticket_id = card_machine::buy(&machine, ctx.signer())?;
        // The reveal's own failure is rolled back alone; the purchase stands.
        let _ = card_machine::reveal(&machine, ctx.signer(), &ticket_id);
        ctx.model().update_attempts(|n| n + 1);
        Ok(ticket_id)
    }
}
