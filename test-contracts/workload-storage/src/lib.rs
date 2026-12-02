#![no_std]
contract!(
    name = "workload_storage",
    storage = "packed-sample: packed;"
);

use built_in_types::numbers_types::Decimal;
use core::ops::Bound;
use stdlib::*;

#[derive(Clone, Default, Storage)]
struct Sample {
    weight: Integer,
    index: Integer,
    credit: Integer,
    remainder: Integer,
}

impl From<PackedSample> for Sample {
    fn from(value: PackedSample) -> Self {
        Self {
            weight: value.weight,
            index: value.index,
            credit: value.credit,
            remainder: value.remainder,
        }
    }
}

impl From<Sample> for PackedSample {
    fn from(value: Sample) -> Self {
        Self {
            weight: value.weight,
            index: value.index,
            credit: value.credit,
            remainder: value.remainder,
        }
    }
}

#[derive(Clone, Default, Store, Model)]
#[storage(packed)]
struct LocalSample {
    weight: Integer,
    index: Integer,
    credit: Integer,
    remainder: Integer,
}

#[derive(Clone, Default, PartialEq, Storage)]
#[storage(packed)]
struct ScalarSample {
    flag: bool,
    count: u32,
    offset: i32,
    height: u64,
    delta: i64,
    price: Decimal,
}

#[derive(Clone, Default, Storage)]
enum Choice {
    #[default]
    Empty,
    Sample(LocalSample),
}

#[derive(Clone, Default, StorageRoot)]
struct PaginationStorage {
    entries: Map<String, String>,
    split: Map<u64, Sample>,
    packed: Map<u64, PackedSample>,
    local: LocalSample,
    optional: Option<LocalSample>,
    choice: Choice,
    scalars: ScalarSample,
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

    fn exercise_packed(ctx: &ProcContext, value: PackedSample) {
        let m = ctx.model();
        let local = LocalSample {
            weight: value.weight,
            index: value.index,
            credit: value.credit,
            remainder: value.remainder,
        };
        m.packed().set(&7, value);
        let handle = m.local();
        assert!(handle.remove());
        assert!(handle.try_load().is_none());
        handle.set(LocalSample::default());
        assert_eq!(handle.load().credit, Integer::from(0));
        handle.set(local.clone());
        assert_eq!(handle.load().credit, local.credit);
        m.set_optional(Some(local.clone()));
        assert_eq!(m.optional().unwrap().load().weight, local.weight);
        m.set_optional(None);
        assert!(m.optional().is_none());
        m.set_choice(Choice::Sample(local.clone()));
        assert!(matches!(m.choice().load(), Choice::Sample(v) if v.remainder == local.remainder));
        let scalars = ScalarSample {
            flag: true,
            count: u32::MAX,
            offset: i32::MIN,
            height: u64::MAX,
            delta: i64::MIN,
            price: Decimal::from("-1.25"),
        };
        m.scalars().set(scalars.clone());
        assert!(m.scalars().load() == scalars);
        let entry = m.packed().get(&7).unwrap();
        assert_eq!(m.packed().keys().collect::<Vec<_>>(), [7]);
        let original = entry.load();
        let mut replacement = original.clone();
        replacement.credit = if local.credit == Integer::from(0) {
            Integer::from(1)
        } else {
            Integer::from(0)
        };
        let new_credit = replacement.credit;
        m.packed().set(&7, replacement);
        assert_eq!(entry.load().credit, new_credit);
        m.packed().set(&7, original);
        m.set_choice(Choice::Empty);
        assert!(matches!(m.choice().load(), Choice::Empty));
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
            m.packed().set(&key, sample.into());
        } else {
            m.split().set(&key, sample);
        }
    }

    fn set_credit(ctx: &ProcContext, packed: bool, key: u64, credit: String) {
        let m = ctx.model();
        let credit = Integer::from(credit.as_str());
        if packed {
            let mut sample = Sample::from(m.packed().get_value(&key).unwrap());
            sample.credit = credit;
            m.packed().set(&key, sample.into());
        } else {
            m.split().get(&key).unwrap().set_credit(credit);
        }
    }

    fn sample(ctx: &ViewContext, packed: bool, key: u64) -> Option<Vec<String>> {
        let m = ctx.model();
        let sample = if packed {
            Sample::from(m.packed().get_value(&key)?)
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
            Sample::from(m.packed().get_value(&key).unwrap())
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
            m.packed().set(&key, sample.into());
        } else {
            m.split().set(&key, sample);
        }
    }

    fn credit(ctx: &ViewContext, packed: bool, key: u64) -> Option<String> {
        let m = ctx.model();
        let credit = if packed {
            Sample::from(m.packed().get_value(&key)?).credit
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
