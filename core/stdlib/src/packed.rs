use alloc::{rc::Rc, vec::Vec};
use core::marker::PhantomData;

use crate::keycodec::{TAG_INT_MAX, TAG_INT_MIN, TAG_INT_ZERO};
use crate::{
    CodecError, IndexEntry, KeyElement, KeyPath, ReadStorage, Retrieve, Store, WriteStorage,
};

/// Point lookup for map values whose entire record occupies one storage leaf.
pub trait PackedMap<K, V> {
    fn get_value(&self, key: &K) -> Option<V>;
}

/// Live whole-record accessor generated for a record with a packed layout.
pub struct PackedModel<S, T> {
    ctx: Rc<S>,
    pub base_path: KeyPath,
    value: PhantomData<T>,
}

impl<S: ReadStorage, T: Retrieve<S>> PackedModel<S, T> {
    #[doc(hidden)]
    pub fn new(ctx: Rc<S>, base_path: KeyPath) -> Self {
        Self {
            ctx,
            base_path,
            value: PhantomData,
        }
    }

    pub fn try_load(&self) -> Option<T> {
        T::__get(&self.ctx, self.base_path.clone())
    }

    pub fn load(&self) -> T {
        self.try_load().expect("missing packed record")
    }

    #[doc(hidden)]
    pub fn __index_entries(&self) -> Vec<IndexEntry> {
        Vec::new()
    }

    #[doc(hidden)]
    pub fn with_index(self, _: KeyPath, _: Vec<u8>) -> Self {
        self
    }
}

impl<S: WriteStorage, T: Store<S>> PackedModel<S, T> {
    pub fn set(&self, value: T) {
        T::__set(&self.ctx, self.base_path.clone(), value);
    }

    pub fn remove(&self) -> bool {
        self.ctx.__delete(&self.base_path)
    }
}

/// Scalar types supported by the packed record storage layout.
#[diagnostic::on_unimplemented(
    message = "packed fields must be bool, u32, i32, u64, i64, Integer or Decimal"
)]
pub trait PackedField: KeyElement {
    fn encode_field(&self, bytes: &mut Vec<u8>) {
        self.encode_to(bytes);
    }

    fn decode_field(bytes: &[u8]) -> Result<(Self, &[u8]), CodecError> {
        let (value, rest) = Self::decode_from(bytes)?;
        // A leading zero magnitude byte (ones for negative integers) is redundant.
        if let [tag, first, ..] = bytes
            && (((TAG_INT_MIN..TAG_INT_ZERO).contains(tag) && *first == 0xff)
                || ((TAG_INT_ZERO + 1..=TAG_INT_MAX).contains(tag) && *first == 0))
        {
            return Err(CodecError::NonCanonical);
        }
        Ok((value, rest))
    }
}

impl PackedField for bool {}
impl PackedField for u32 {}
impl PackedField for i32 {}
impl PackedField for u64 {}
impl PackedField for i64 {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packed_integers_require_minimal_encodings() {
        for bytes in [
            &[0x15, 0][..],
            &[0x16, 0, 1],
            &[0x13, 0xff],
            &[0x12, 0xff, 0xfe],
        ] {
            assert_eq!(i64::decode_field(bytes), Err(CodecError::NonCanonical));
        }
        for n in [i64::MIN, -256, -1, 0, 1, 256, i64::MAX] {
            assert_eq!(i64::decode_field(&n.encode()), Ok((n, &[][..])));
        }
        assert_eq!(
            u64::decode_field(&u64::MAX.encode()),
            Ok((u64::MAX, &[][..]))
        );
    }
}
