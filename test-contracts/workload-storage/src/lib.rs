#![no_std]
contract!(name = "workload_storage");

use built_in_types::numbers_types::Integer;
use core::ops::Bound;
use stdlib::*;

#[derive(Clone, Default, Storage)]
struct Sample {
    weight: Integer,
    index: Integer,
    credit: Integer,
    remainder: Integer,
}

impl Sample {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(4 * 33);
        for field in [&self.weight, &self.index, &self.credit, &self.remainder] {
            field.encode_to(&mut bytes);
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Self {
        let (weight, bytes) = Integer::decode_from(bytes).unwrap();
        let (index, bytes) = Integer::decode_from(bytes).unwrap();
        let (credit, bytes) = Integer::decode_from(bytes).unwrap();
        let (remainder, bytes) = Integer::decode_from(bytes).unwrap();
        assert!(bytes.is_empty());
        Self {
            weight,
            index,
            credit,
            remainder,
        }
    }
}

#[derive(Clone, Default, StorageRoot)]
struct PaginationStorage {
    entries: Map<String, String>,
    split: Map<u64, Sample>,
    packed: Map<u64, Vec<u8>>,
}

impl Guest for WorkloadStorage {
    fn init(ctx: &ProcContext) -> Contract {
        PaginationStorage::default().init(ctx);
        ctx.contract()
    }

    fn seed_entries(ctx: &ProcContext, start: u32, count: u32) {
        assert!(count <= 128);
        let end = start.checked_add(count).expect("entry range overflow");
        let model = ctx.model();
        for index in start..end {
            model
                .entries()
                .set(&format!("entry-{index:08}"), format!("value-{index:08}"));
        }
    }

    fn entries_page(
        ctx: &ViewContext,
        cursor: Option<String>,
        limit: u32,
        descending: bool,
    ) -> Vec<Entry> {
        assert!(limit <= 128);
        let cursor = cursor.map_or(Bound::Unbounded, Bound::Excluded);
        let bounds = if descending {
            (Bound::Unbounded, cursor)
        } else {
            (cursor, Bound::Unbounded)
        };
        let model = ctx.model();
        let range = model.entries().range(bounds);
        let range = if descending { range.rev() } else { range };
        range
            .entries()
            .take(limit as usize)
            .map(|(key, value)| Entry { key, value })
            .collect()
    }

    fn put_sample(ctx: &ProcContext, packed: bool, key: u64, fields: Vec<String>) {
        let [weight, index, credit, remainder] = <[String; 4]>::try_from(fields)
            .expect("four fields")
            .map(|field| Integer::from(field.as_str()));
        let sample = Sample {
            weight,
            index,
            credit,
            remainder,
        };
        let m = ctx.model();
        if packed {
            m.packed().set(&key, sample.encode());
        } else {
            m.split().set(&key, sample);
        }
    }

    fn set_credit(ctx: &ProcContext, packed: bool, key: u64, credit: String) {
        let m = ctx.model();
        let credit = Integer::from(credit.as_str());
        if packed {
            let mut sample = Sample::decode(&m.packed().get(&key).unwrap());
            sample.credit = credit;
            m.packed().set(&key, sample.encode());
        } else {
            m.split().get(&key).unwrap().set_credit(credit);
        }
    }

    fn sample(ctx: &ViewContext, packed: bool, key: u64) -> Option<Vec<String>> {
        let m = ctx.model();
        let sample = if packed {
            Sample::decode(&m.packed().get(&key)?)
        } else {
            m.split().get(&key)?.load()
        };
        Some(
            [sample.weight, sample.index, sample.credit, sample.remainder]
                .map(|value| value.to_string())
                .to_vec(),
        )
    }

    fn increment_sample(ctx: &ProcContext, packed: bool, key: u64) {
        let m = ctx.model();
        let mut sample = if packed {
            Sample::decode(&m.packed().get(&key).unwrap())
        } else {
            m.split().get(&key).unwrap().load()
        };
        for field in [
            &mut sample.weight,
            &mut sample.index,
            &mut sample.credit,
            &mut sample.remainder,
        ] {
            *field = field.add(Integer::from(1)).unwrap();
        }
        if packed {
            m.packed().set(&key, sample.encode());
        } else {
            m.split().set(&key, sample);
        }
    }

    fn credit(ctx: &ViewContext, packed: bool, key: u64) -> Option<String> {
        let m = ctx.model();
        let credit = if packed {
            Sample::decode(&m.packed().get(&key)?).credit
        } else {
            m.split().get(&key)?.credit()
        };
        Some(credit.to_string())
    }

    fn remove_sample(ctx: &ProcContext, packed: bool, key: u64) -> bool {
        if packed {
            ctx.model().packed().remove(&key)
        } else {
            ctx.model().split().remove(&key)
        }
    }
}
