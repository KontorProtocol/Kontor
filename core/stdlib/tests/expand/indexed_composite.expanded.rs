extern crate alloc;
use stdlib::{Model, Storage};
mod error {
    pub type Error = String;
}
type Map<K, V> = stdlib::StorageMap<K, V, ()>;
#[index(eligible, by = (active, challenge))]
struct Agreement {
    #[index]
    active: bool,
    challenge: Option<u64>,
}
#[automatically_derived]
impl ::core::clone::Clone for Agreement {
    #[inline]
    fn clone(&self) -> Self {
        Agreement {
            active: ::core::clone::Clone::clone(&self.active),
            challenge: ::core::clone::Clone::clone(&self.challenge),
        }
    }
}
#[automatically_derived]
impl<__S: stdlib::WriteStorage + stdlib::ReadStorage + ?Sized> stdlib::Store<__S>
for Agreement {
    const STORES_ROOT: bool = false;
    fn __set(ctx: &alloc::rc::Rc<__S>, base_path: stdlib::KeyPath, value: Agreement) {
        stdlib::WriteStorage::__set(ctx, base_path.push_interned(0u8), value.active);
        stdlib::WriteStorage::__set(ctx, base_path.push_interned(1u8), value.challenge);
    }
}
pub struct AgreementModel<__S> {
    pub base_path: stdlib::KeyPath,
    ctx: alloc::rc::Rc<__S>,
}
#[doc(hidden)]
pub type __AgreementModelFor<__S> = AgreementModel<__S>;
impl<__S: stdlib::ReadStorage + 'static> AgreementModel<__S> {
    pub fn new(ctx: alloc::rc::Rc<__S>, base_path: stdlib::KeyPath) -> Self {
        Self {
            base_path: base_path.clone(),
            ctx,
        }
    }
    pub fn __index_entries(&self) -> alloc::vec::Vec<stdlib::IndexEntry> {
        let __idx_active = self.active();
        let __idx_challenge = self.challenge();
        let mut entries = alloc::vec::Vec::new();
        entries
            .push(stdlib::IndexEntry {
                name_id: 0u8,
                bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                    ::alloc::intrinsics::write_box_via_move(
                        ::alloc::boxed::Box::new_uninit(),
                        [stdlib::IndexKey::index_key(&__idx_active)],
                    ),
                ),
                sort: None,
                projection: None,
            });
        entries
            .push(stdlib::IndexEntry {
                name_id: 1u8,
                bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                    ::alloc::intrinsics::write_box_via_move(
                        ::alloc::boxed::Box::new_uninit(),
                        [
                            stdlib::IndexKey::index_key(&__idx_active),
                            stdlib::IndexKey::index_key(&__idx_challenge),
                        ],
                    ),
                ),
                sort: None,
                projection: None,
            });
        entries
    }
    pub fn active(&self) -> bool {
        stdlib::ReadStorage::__get(&self.ctx, self.base_path.push_interned(0u8)).unwrap()
    }
    pub fn challenge(&self) -> Option<u64> {
        let base_path = self.base_path.push_interned(1u8);
        let variant = stdlib::ReadStorage::__get_keys::<
            alloc::string::String,
        >(&self.ctx, &base_path)
            .next();
        match variant.as_deref() {
            None | Some("none") => None,
            Some("some") => stdlib::ReadStorage::__get(&self.ctx, base_path.push("some")),
            _ => {
                ::core::panicking::panic_fmt(format_args!("Invalid Option storage tag"));
            }
        }
    }
    pub fn load(&self) -> Agreement {
        Agreement {
            active: self.active(),
            challenge: self.challenge(),
        }
    }
}
pub struct AgreementWriteModel<__S: stdlib::HasViewStorage> {
    pub base_path: stdlib::KeyPath,
    ctx: alloc::rc::Rc<__S>,
    index_binding: Option<(stdlib::KeyPath, alloc::vec::Vec<u8>)>,
    model: AgreementModel<__S::View>,
}
#[doc(hidden)]
pub type __AgreementWriteModelFor<__S> = AgreementWriteModel<__S>;
impl<
    __S: stdlib::ReadStorage + stdlib::WriteStorage + stdlib::HasViewStorage + 'static,
> AgreementWriteModel<__S> {
    pub fn new(ctx: alloc::rc::Rc<__S>, base_path: stdlib::KeyPath) -> Self {
        let view_storage = stdlib::HasViewStorage::view_storage(&*ctx);
        Self {
            base_path: base_path.clone(),
            ctx,
            index_binding: None,
            model: AgreementModel::new(
                alloc::rc::Rc::new(view_storage),
                base_path.clone(),
            ),
        }
    }
    pub fn with_index(
        mut self,
        index_root: stdlib::KeyPath,
        index_key: alloc::vec::Vec<u8>,
    ) -> Self {
        self.index_binding = Some((index_root, index_key));
        self
    }
    pub fn active(&self) -> bool {
        stdlib::ReadStorage::__get(&self.ctx, self.base_path.push_interned(0u8)).unwrap()
    }
    pub fn challenge(&self) -> Option<u64> {
        let base_path = self.base_path.push_interned(1u8);
        let variant = stdlib::ReadStorage::__get_keys::<
            alloc::string::String,
        >(&self.ctx, &base_path)
            .next();
        match variant.as_deref() {
            None | Some("none") => None,
            Some("some") => stdlib::ReadStorage::__get(&self.ctx, base_path.push("some")),
            _ => {
                ::core::panicking::panic_fmt(format_args!("Invalid Option storage tag"));
            }
        }
    }
    pub fn set_active(&self, value: bool) {
        let path = self.base_path.push_interned(0u8);
        let old: bool = stdlib::ReadStorage::__get(&self.ctx, path.clone()).unwrap();
        let new = value;
        if let Some((index_root, index_key)) = &self.index_binding {
            let __idx_challenge = self.challenge();
            stdlib::apply_index_diff(
                &self.ctx,
                index_root,
                index_key,
                &[
                    stdlib::IndexEntry {
                        name_id: 0u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [stdlib::IndexKey::index_key(&old)],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                    stdlib::IndexEntry {
                        name_id: 1u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [
                                    stdlib::IndexKey::index_key(&old),
                                    stdlib::IndexKey::index_key(&__idx_challenge),
                                ],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                ],
                &[
                    stdlib::IndexEntry {
                        name_id: 0u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [stdlib::IndexKey::index_key(&new)],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                    stdlib::IndexEntry {
                        name_id: 1u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [
                                    stdlib::IndexKey::index_key(&new),
                                    stdlib::IndexKey::index_key(&__idx_challenge),
                                ],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                ],
            );
        }
        stdlib::WriteStorage::__set(&self.ctx, path, new);
    }
    pub fn update_active(&self, f: impl Fn(bool) -> bool) {
        let path = self.base_path.push_interned(0u8);
        let old: bool = stdlib::ReadStorage::__get(&self.ctx, path.clone()).unwrap();
        let new = f(old.clone());
        if let Some((index_root, index_key)) = &self.index_binding {
            let __idx_challenge = self.challenge();
            stdlib::apply_index_diff(
                &self.ctx,
                index_root,
                index_key,
                &[
                    stdlib::IndexEntry {
                        name_id: 0u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [stdlib::IndexKey::index_key(&old)],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                    stdlib::IndexEntry {
                        name_id: 1u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [
                                    stdlib::IndexKey::index_key(&old),
                                    stdlib::IndexKey::index_key(&__idx_challenge),
                                ],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                ],
                &[
                    stdlib::IndexEntry {
                        name_id: 0u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [stdlib::IndexKey::index_key(&new)],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                    stdlib::IndexEntry {
                        name_id: 1u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [
                                    stdlib::IndexKey::index_key(&new),
                                    stdlib::IndexKey::index_key(&__idx_challenge),
                                ],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                ],
            );
        }
        stdlib::WriteStorage::__set(&self.ctx, path, new);
    }
    pub fn try_update_active(
        &self,
        f: impl Fn(bool) -> Result<bool, crate::error::Error>,
    ) -> Result<(), crate::error::Error> {
        let path = self.base_path.push_interned(0u8);
        let old: bool = stdlib::ReadStorage::__get(&self.ctx, path.clone()).unwrap();
        let new = f(old.clone())?;
        if let Some((index_root, index_key)) = &self.index_binding {
            let __idx_challenge = self.challenge();
            stdlib::apply_index_diff(
                &self.ctx,
                index_root,
                index_key,
                &[
                    stdlib::IndexEntry {
                        name_id: 0u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [stdlib::IndexKey::index_key(&old)],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                    stdlib::IndexEntry {
                        name_id: 1u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [
                                    stdlib::IndexKey::index_key(&old),
                                    stdlib::IndexKey::index_key(&__idx_challenge),
                                ],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                ],
                &[
                    stdlib::IndexEntry {
                        name_id: 0u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [stdlib::IndexKey::index_key(&new)],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                    stdlib::IndexEntry {
                        name_id: 1u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [
                                    stdlib::IndexKey::index_key(&new),
                                    stdlib::IndexKey::index_key(&__idx_challenge),
                                ],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                ],
            );
        }
        stdlib::WriteStorage::__set(&self.ctx, path, new);
        Ok(())
    }
    pub fn set_challenge(&self, value: Option<u64>) {
        let path = self.base_path.push_interned(1u8);
        let old = self.challenge();
        let new = value;
        if let Some((index_root, index_key)) = &self.index_binding {
            let __idx_active = self.active();
            stdlib::apply_index_diff(
                &self.ctx,
                index_root,
                index_key,
                &[
                    stdlib::IndexEntry {
                        name_id: 1u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [
                                    stdlib::IndexKey::index_key(&__idx_active),
                                    stdlib::IndexKey::index_key(&old),
                                ],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                ],
                &[
                    stdlib::IndexEntry {
                        name_id: 1u8,
                        bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                            ::alloc::intrinsics::write_box_via_move(
                                ::alloc::boxed::Box::new_uninit(),
                                [
                                    stdlib::IndexKey::index_key(&__idx_active),
                                    stdlib::IndexKey::index_key(&new),
                                ],
                            ),
                        ),
                        sort: None,
                        projection: None,
                    },
                ],
            );
        }
        stdlib::WriteStorage::__set(&self.ctx, path, new);
    }
    pub fn load(&self) -> Agreement {
        Agreement {
            active: self.active(),
            challenge: self.challenge(),
        }
    }
}
impl<__S: stdlib::HasViewStorage> core::ops::Deref for AgreementWriteModel<__S> {
    type Target = AgreementModel<__S::View>;
    fn deref(&self) -> &Self::Target {
        &self.model
    }
}
#[automatically_derived]
impl stdlib::Indexed for Agreement {
    const HAS_INDEXES: bool = true;
    fn index_entries(&self) -> alloc::vec::Vec<stdlib::IndexEntry> {
        let mut entries = alloc::vec::Vec::new();
        entries
            .push(stdlib::IndexEntry {
                name_id: 0u8,
                bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                    ::alloc::intrinsics::write_box_via_move(
                        ::alloc::boxed::Box::new_uninit(),
                        [stdlib::IndexKey::index_key(&self.active)],
                    ),
                ),
                sort: None,
                projection: None,
            });
        entries
            .push(stdlib::IndexEntry {
                name_id: 1u8,
                bucket: ::alloc::boxed::box_assume_init_into_vec_unsafe(
                    ::alloc::intrinsics::write_box_via_move(
                        ::alloc::boxed::Box::new_uninit(),
                        [
                            stdlib::IndexKey::index_key(&self.active),
                            stdlib::IndexKey::index_key(&self.challenge),
                        ],
                    ),
                ),
                sort: None,
                projection: None,
            });
        entries
    }
}
pub trait AgreementIndex<K>: stdlib::IndexScan<K> + Sized
where
    K: stdlib::KeyElement + Clone + 'static,
{
    fn active(&self, active: bool) -> stdlib::IndexQuery<'_, K, Self> {
        let __b0 = stdlib::IndexKey::index_key(&active);
        stdlib::IndexQuery::new(self, 0u8, alloc::vec::Vec::from([__b0]))
    }
    fn eligible(
        &self,
        active: bool,
        challenge: impl core::convert::Into<stdlib::Presence>,
    ) -> stdlib::IndexQuery<'_, K, Self> {
        let __b0 = stdlib::IndexKey::index_key(&active);
        let __b1 = {
            let __p: stdlib::Presence = challenge.into();
            stdlib::IndexKey::index_key(&__p)
        };
        stdlib::IndexQuery::new(self, 1u8, alloc::vec::Vec::from([__b0, __b1]))
    }
}
struct AgreementStorage {
    agreements: Map<u64, Agreement>,
}
pub struct AgreementStorageModel<__S> {
    pub base_path: stdlib::KeyPath,
    ctx: alloc::rc::Rc<__S>,
}
#[doc(hidden)]
pub type __AgreementStorageModelFor<__S> = AgreementStorageModel<__S>;
impl<__S: stdlib::ReadStorage + 'static> AgreementStorageModel<__S> {
    pub fn new(ctx: alloc::rc::Rc<__S>, base_path: stdlib::KeyPath) -> Self {
        Self {
            base_path: base_path.clone(),
            ctx,
        }
    }
    pub fn __index_entries(&self) -> alloc::vec::Vec<stdlib::IndexEntry> {
        let mut entries = alloc::vec::Vec::new();
        entries
    }
    pub fn agreements(&self) -> AgreementStorageAgreementsModel<__S> {
        AgreementStorageAgreementsModel {
            base_path: self.base_path.push_interned(0u8),
            index_path: self.base_path.push_interned(128u8),
            ctx: self.ctx.clone(),
        }
    }
    pub fn load(&self) -> AgreementStorage {
        AgreementStorage {
            agreements: self.agreements().load(),
        }
    }
}
pub struct AgreementStorageAgreementsModel<__S> {
    pub base_path: stdlib::KeyPath,
    index_path: stdlib::KeyPath,
    ctx: alloc::rc::Rc<__S>,
}
impl<__S> Clone for AgreementStorageAgreementsModel<__S> {
    fn clone(&self) -> Self {
        Self {
            base_path: self.base_path.clone(),
            index_path: self.index_path.clone(),
            ctx: self.ctx.clone(),
        }
    }
}
impl<__S: stdlib::ReadStorage + 'static> AgreementStorageAgreementsModel<__S> {
    pub fn get(&self, key: &u64) -> Option<__AgreementModelFor<__S>> {
        let base_path = self.base_path.push_element(key);
        stdlib::ReadStorage::__exists(&self.ctx, &base_path)
            .then(|| __AgreementModelFor::<__S>::new(self.ctx.clone(), base_path))
    }
    pub fn load(&self) -> Map<u64, Agreement> {
        Map::new(&[])
    }
    pub fn keys(&self) -> impl Iterator<Item = u64> {
        self.range(..).keys()
    }
    pub fn range(
        &self,
        range: impl core::ops::RangeBounds<u64>,
    ) -> stdlib::KeyRange<u64, __S, Agreement> {
        stdlib::KeyRange::new(self.ctx.clone(), self.base_path.clone(), range)
    }
}
type __AgreementStorageAgreementsModelLookupKey = u64;
type __AgreementStorageAgreementsModelLookupValue = Agreement;
#[allow(non_snake_case)]
mod __AgreementStorageAgreementsModel_packed_lookup {
    use super::*;
    impl<
        __S: stdlib::ReadStorage + 'static,
    > stdlib::PackedMap<
        __AgreementStorageAgreementsModelLookupKey,
        __AgreementStorageAgreementsModelLookupValue,
    > for AgreementStorageAgreementsModel<__S>
    where
        __AgreementStorageAgreementsModelLookupValue: stdlib::Retrieve<__S>,
    {
        fn get_value(
            &self,
            key: &__AgreementStorageAgreementsModelLookupKey,
        ) -> Option<__AgreementStorageAgreementsModelLookupValue> {
            stdlib::ReadStorage::__get(&self.ctx, self.base_path.push_element(key))
        }
    }
}
impl<__S: stdlib::ReadStorage + 'static> stdlib::IndexScan<u64>
for AgreementStorageAgreementsModel<__S> {
    type Storage = __S;
    fn __index_bucket(
        &self,
        index_id: u8,
        bucket: &[&[u8]],
    ) -> stdlib::KeyRange<u64, __S> {
        let bucket = self.index_path.push_interned(index_id).push_raw_elements(bucket);
        stdlib::KeyRange::new(self.ctx.clone(), bucket, ..)
    }
}
impl<__S: stdlib::ReadStorage + 'static> AgreementIndex<u64>
for AgreementStorageAgreementsModel<__S> {}
pub struct AgreementStorageWriteModel<__S: stdlib::HasViewStorage> {
    pub base_path: stdlib::KeyPath,
    ctx: alloc::rc::Rc<__S>,
    index_binding: Option<(stdlib::KeyPath, alloc::vec::Vec<u8>)>,
    model: AgreementStorageModel<__S::View>,
}
#[doc(hidden)]
pub type __AgreementStorageWriteModelFor<__S> = AgreementStorageWriteModel<__S>;
impl<
    __S: stdlib::ReadStorage + stdlib::WriteStorage + stdlib::HasViewStorage + 'static,
> AgreementStorageWriteModel<__S> {
    pub fn new(ctx: alloc::rc::Rc<__S>, base_path: stdlib::KeyPath) -> Self {
        let view_storage = stdlib::HasViewStorage::view_storage(&*ctx);
        Self {
            base_path: base_path.clone(),
            ctx,
            index_binding: None,
            model: AgreementStorageModel::new(
                alloc::rc::Rc::new(view_storage),
                base_path.clone(),
            ),
        }
    }
    pub fn with_index(
        mut self,
        index_root: stdlib::KeyPath,
        index_key: alloc::vec::Vec<u8>,
    ) -> Self {
        self.index_binding = Some((index_root, index_key));
        self
    }
    pub fn agreements(&self) -> AgreementStorageAgreementsWriteModel<__S> {
        AgreementStorageAgreementsWriteModel {
            base_path: self.base_path.push_interned(0u8),
            index_path: self.base_path.push_interned(128u8),
            ctx: self.ctx.clone(),
        }
    }
    pub fn load(&self) -> AgreementStorage {
        AgreementStorage {
            agreements: self.agreements().load(),
        }
    }
}
impl<__S: stdlib::HasViewStorage> core::ops::Deref for AgreementStorageWriteModel<__S> {
    type Target = AgreementStorageModel<__S::View>;
    fn deref(&self) -> &Self::Target {
        &self.model
    }
}
pub struct AgreementStorageAgreementsWriteModel<__S> {
    pub base_path: stdlib::KeyPath,
    index_path: stdlib::KeyPath,
    ctx: alloc::rc::Rc<__S>,
}
impl<__S> Clone for AgreementStorageAgreementsWriteModel<__S> {
    fn clone(&self) -> Self {
        Self {
            base_path: self.base_path.clone(),
            index_path: self.index_path.clone(),
            ctx: self.ctx.clone(),
        }
    }
}
impl<
    __S: stdlib::ReadStorage + stdlib::WriteStorage + stdlib::HasViewStorage + 'static,
> AgreementStorageAgreementsWriteModel<__S> {
    pub fn get(&self, key: &u64) -> Option<__AgreementWriteModelFor<__S>> {
        let base_path = self.base_path.push_element(key);
        stdlib::ReadStorage::__exists(&self.ctx, &base_path)
            .then(|| {
                __AgreementWriteModelFor::<__S>::new(self.ctx.clone(), base_path)
                    .with_index(self.index_path.clone(), stdlib::KeyElement::encode(key))
            })
    }
    pub fn set(&self, key: &u64, value: Agreement) {
        if <Agreement as stdlib::Indexed>::HAS_INDEXES {
            let key_bytes = stdlib::KeyElement::encode(key);
            let new_entries = stdlib::Indexed::index_entries(&value);
            let old_entries = self
                .get(key)
                .map(|m| m.__index_entries())
                .unwrap_or_default();
            stdlib::apply_index_diff(
                &self.ctx,
                &self.index_path,
                &key_bytes,
                &old_entries,
                &new_entries,
            );
        }
        stdlib::WriteStorage::__set(&self.ctx, self.base_path.push_element(key), value);
    }
    /// Remove the entry and its index rows. Returns true if a live value existed.
    pub fn remove(&self, key: &u64) -> bool {
        if <Agreement as stdlib::Indexed>::HAS_INDEXES {
            let key_bytes = stdlib::KeyElement::encode(key);
            let old_entries = self
                .get(key)
                .map(|m| m.__index_entries())
                .unwrap_or_default();
            stdlib::apply_index_diff(
                &self.ctx,
                &self.index_path,
                &key_bytes,
                &old_entries,
                &[],
            );
        }
        stdlib::WriteStorage::__delete(&self.ctx, &self.base_path.push_element(key))
    }
    pub fn load(&self) -> Map<u64, Agreement> {
        Map::new(&[])
    }
    pub fn keys(&self) -> impl Iterator<Item = u64> {
        self.range(..).keys()
    }
    pub fn range(
        &self,
        range: impl core::ops::RangeBounds<u64>,
    ) -> stdlib::KeyRange<u64, __S, Agreement> {
        stdlib::KeyRange::new(self.ctx.clone(), self.base_path.clone(), range)
    }
}
type __AgreementStorageAgreementsWriteModelLookupKey = u64;
type __AgreementStorageAgreementsWriteModelLookupValue = Agreement;
#[allow(non_snake_case)]
mod __AgreementStorageAgreementsWriteModel_packed_lookup {
    use super::*;
    impl<
        __S: stdlib::ReadStorage + stdlib::WriteStorage + stdlib::HasViewStorage
            + 'static,
    > stdlib::PackedMap<
        __AgreementStorageAgreementsWriteModelLookupKey,
        __AgreementStorageAgreementsWriteModelLookupValue,
    > for AgreementStorageAgreementsWriteModel<__S>
    where
        __AgreementStorageAgreementsWriteModelLookupValue: stdlib::Retrieve<__S>,
    {
        fn get_value(
            &self,
            key: &__AgreementStorageAgreementsWriteModelLookupKey,
        ) -> Option<__AgreementStorageAgreementsWriteModelLookupValue> {
            stdlib::ReadStorage::__get(&self.ctx, self.base_path.push_element(key))
        }
    }
}
impl<
    __S: stdlib::ReadStorage + stdlib::WriteStorage + stdlib::HasViewStorage + 'static,
> stdlib::IndexScan<u64> for AgreementStorageAgreementsWriteModel<__S> {
    type Storage = __S;
    fn __index_bucket(
        &self,
        index_id: u8,
        bucket: &[&[u8]],
    ) -> stdlib::KeyRange<u64, __S> {
        let bucket = self.index_path.push_interned(index_id).push_raw_elements(bucket);
        stdlib::KeyRange::new(self.ctx.clone(), bucket, ..)
    }
}
impl<
    __S: stdlib::ReadStorage + stdlib::WriteStorage + stdlib::HasViewStorage + 'static,
> AgreementIndex<u64> for AgreementStorageAgreementsWriteModel<__S> {}
