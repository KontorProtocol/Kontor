use heck::ToPascalCase;
use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote};
use syn::{
    Attribute, DataEnum, DataStruct, Error, Fields, GenericArgument, Ident, PathArguments, Result,
    Type, spanned::Spanned,
};

use crate::index_decl::{self, IndexDecl};
use crate::utils;

/// The local an index-participating field is read into once, so building entries
/// (and a setter's old + new sides) never re-reads the same storage slot.
fn idx_local(field: &Ident) -> Ident {
    Ident::new(&format!("__idx_{field}"), field.span())
}

pub fn generate_struct(
    data_struct: &DataStruct,
    struct_attrs: &[Attribute],
    type_name: &Ident,
    write: bool,
) -> Result<TokenStream> {
    match &data_struct.fields {
        Fields::Named(fields) => {
            utils::check_struct_field_count(fields, type_name.span())?;
            // The struct's declared secondary indexes (field-level `#[index]` +
            // struct-level `#[index(...)]`). The single source the in-place
            // setters reconcile against and the read model reads back for diffs.
            let decls = index_decl::parse(struct_attrs, fields)?;
            let write_prefix = if write { "Write" } else { "" };
            let read_only_model_name = Ident::new(&format!("{}Model", type_name), type_name.span());
            let model_name = Ident::new(
                &format!("{}{}Model", type_name, write_prefix),
                type_name.span(),
            );
            let alias_name = Ident::new(
                &format!("__{}{}ModelFor", type_name, write_prefix),
                type_name.span(),
            );
            // Models are GENERIC over the storage handle (`__S`), bounded per
            // side — nothing below names `crate::context::*`, which is what
            // lets the derive expand in crates with no context of their own
            // (the shared `built-in-types`). The write model embeds a read
            // model over `__S::View`, so its struct def carries the
            // `HasViewStorage` bound (the field type projects through it).
            let struct_generics = if write {
                quote! { <__S: stdlib::HasViewStorage> }
            } else {
                quote! { <__S> }
            };
            let impl_generics = if write {
                quote! { <__S: stdlib::ReadStorage + stdlib::WriteStorage + stdlib::HasViewStorage + 'static> }
            } else {
                quote! { <__S: stdlib::ReadStorage + 'static> }
            };

            let mut special_models = vec![];

            let getters = fields.named.iter().enumerate().map(|(field_idx, field)| {
                let field_name = field.ident.as_ref().unwrap();
                // Per-type interned path id for this field's structural name: its
                // declaration index. Emitted as a `push_interned` dict-ref instead
                // of the full field-name string (see `keycodec` TAG_DICT). The id
                // is private to this type and stable for the life of the contract
                // (no in-place upgrades), so declaration order is a fine, dense key.
                let field_id = field_idx as u8;
                let field_ty = &field.ty;

                if utils::is_map_type(field_ty) {
                    let (k_ty, v_ty) = get_map_types(field_ty)?;
                    let field_model_name = Ident::new(&format!("{}{}{}Model", type_name, field_name.to_string().to_pascal_case(), write_prefix), field.span());
                    let vi = value_item(write, &v_ty, field.span())?;

                    let entries = if utils::is_scalar_storage_type(&v_ty) {
                        quote! {
                            pub fn entries(&self) -> impl Iterator<Item = (#k_ty, #v_ty)> {
                                self.range(..).entries()
                            }
                        }
                    } else {
                        quote! {}
                    };

                    if vi.is_primitive {
                        // Plain map over a leaf value — no index machinery.
                        let setter = if write {
                            quote! {
                                pub fn set(&self, key: &#k_ty, value: #v_ty) {
                                    stdlib::WriteStorage::__set(&self.ctx, self.base_path.push_element(key), value)
                                }

                                /// Remove a single entry (tombstone). Returns true if a live value existed.
                                pub fn remove(&self, key: &#k_ty) -> bool {
                                    stdlib::WriteStorage::__delete(&self.ctx, &self.base_path.push_element(key))
                                }
                            }
                        } else {
                            quote! {}
                        };

                        special_models.push(quote! {
                            pub struct #field_model_name<__S> {
                                pub base_path: stdlib::KeyPath,
                                ctx: alloc::rc::Rc<__S>,
                            }

                            // Manual Clone: a derive would demand `__S: Clone`,
                            // which the storage handles don't (and needn't) satisfy —
                            // only the `Rc` is cloned.
                            impl<__S> Clone for #field_model_name<__S> {
                                fn clone(&self) -> Self {
                                    Self { base_path: self.base_path.clone(), ctx: self.ctx.clone() }
                                }
                            }

                            impl #impl_generics #field_model_name<__S> {
                                pub fn get(&self, key: &#k_ty) -> Option<#v_ty> {
                                    stdlib::ReadStorage::__get(&self.ctx, self.base_path.push_element(key))
                                }

                                #setter

                                pub fn load(&self) -> Map<#k_ty, #v_ty> {
                                    Map::new(&[])
                                }

                                #entries

                                pub fn keys(&self) -> impl Iterator<Item = #k_ty> {
                                    self.range(..).keys()
                                }

                                pub fn range(&self, range: impl core::ops::RangeBounds<#k_ty>) -> stdlib::KeyRange<#k_ty, __S, #v_ty> {
                                    stdlib::KeyRange::new(self.ctx.clone(), self.base_path.clone(), range)
                                }
                            }
                        });

                        Ok(quote! {
                            pub fn #field_name(&self) -> #field_model_name<__S> {
                                #field_model_name { base_path: self.base_path.push_interned(#field_id), ctx: self.ctx.clone() }
                            }
                        })
                    } else {
                        // Struct value: `get` returns the value model, and the value's
                        // secondary indexes are framework-maintained WHEN it declares
                        // any. Every storage struct is `Indexed` via its `Storage`
                        // derive (empty when no `#[index]`), and `<V as
                        // Indexed>::HAS_INDEXES` is a const — so for a plain struct
                        // value the index diff const-folds away and `set`/`remove` are
                        // the bare write/delete (verified). That's what lets one
                        // `Map<K, V>` serve both plain and indexed values.
                        //
                        // Index rows live in a SIBLING `#idx` root (id = field id |
                        // 0x80) so they never show up in the primary's `keys()`, and the
                        // wholesale `Store` rebuilds the path by the same byte rule (see
                        // `KeyPath::interned_index_sibling`). Field ids are < 128, so the
                        // marker space (128..=255) never collides with a field id.
                        let idx_marker_id: u8 = field_id | 0x80;
                        let v_model_ty = vi
                            .model_ty
                            .expect("a non-primitive map value has a value model");
                        // `<V>Index` (the typed index lookups)
                        // comes from `V`'s own `Storage` derive — this site only sees
                        // `Map<K, V>`, never `V`'s `#[index]` fields — and is empty when
                        // `V` has none. The field model supplies its primitives.
                        let index_trait = index_trait_ident(&v_ty, field.span())?;

                        // On the write model, bind the returned value model to this
                        // index so its indexed-field setters reconcile in place.
                        let with_index_call = if write {
                            quote! { .with_index(self.index_path.clone(), stdlib::KeyElement::encode(key)) }
                        } else {
                            quote! {}
                        };

                        let mutators = if write {
                            quote! {
                                pub fn set(&self, key: &#k_ty, value: #v_ty) {
                                    if <#v_ty as stdlib::Indexed>::HAS_INDEXES {
                                        let key_bytes = stdlib::KeyElement::encode(key);
                                        let new_entries = stdlib::Indexed::index_entries(&value);
                                        let old_entries = self.get(key).map(|m| m.__index_entries()).unwrap_or_default();
                                        stdlib::apply_index_diff(&self.ctx, &self.index_path, &key_bytes, &old_entries, &new_entries);
                                    }
                                    stdlib::WriteStorage::__set(&self.ctx, self.base_path.push_element(key), value);
                                }

                                /// Remove the entry and its index rows. Returns true if a live value existed.
                                pub fn remove(&self, key: &#k_ty) -> bool {
                                    if <#v_ty as stdlib::Indexed>::HAS_INDEXES {
                                        let key_bytes = stdlib::KeyElement::encode(key);
                                        let old_entries = self.get(key).map(|m| m.__index_entries()).unwrap_or_default();
                                        stdlib::apply_index_diff(&self.ctx, &self.index_path, &key_bytes, &old_entries, &[]);
                                    }
                                    stdlib::WriteStorage::__delete(&self.ctx, &self.base_path.push_element(key))
                                }
                            }
                        } else {
                            quote! {}
                        };

                        let lookup_module = format_ident!("__{field_model_name}_packed_lookup");
                        let lookup_key = format_ident!("__{field_model_name}LookupKey");
                        let lookup_value = format_ident!("__{field_model_name}LookupValue");
                        special_models.push(quote! {
                            pub struct #field_model_name<__S> {
                                pub base_path: stdlib::KeyPath,
                                index_path: stdlib::KeyPath,
                                ctx: alloc::rc::Rc<__S>,
                            }

                            // Manual Clone: a derive would demand `__S: Clone` for
                            // the `Rc<__S>` field, which the handles needn't satisfy.
                            impl<__S> Clone for #field_model_name<__S> {
                                fn clone(&self) -> Self {
                                    Self {
                                        base_path: self.base_path.clone(),
                                        index_path: self.index_path.clone(),
                                        ctx: self.ctx.clone(),
                                    }
                                }
                            }

                            impl #impl_generics #field_model_name<__S> {
                                pub fn get(&self, key: &#k_ty) -> Option<#v_model_ty<__S>> {
                                    let base_path = self.base_path.push_element(key);
                                    stdlib::ReadStorage::__exists(&self.ctx, &base_path).then(|| #v_model_ty::<__S>::new(self.ctx.clone(), base_path)#with_index_call)
                                }

                                #mutators

                                pub fn load(&self) -> Map<#k_ty, #v_ty> {
                                    Map::new(&[])
                                }

                                #entries

                                pub fn keys(&self) -> impl Iterator<Item = #k_ty> {
                                    self.range(..).keys()
                                }

                                pub fn range(&self, range: impl core::ops::RangeBounds<#k_ty>) -> stdlib::KeyRange<#k_ty, __S, #v_ty> {
                                    stdlib::KeyRange::new(self.ctx.clone(), self.base_path.clone(), range)
                                }
                            }

                            // Isolate the optional lookup impl from the contract's existing
                            // impl numbering, which contributes to Wasm symbol ordering.
                            type #lookup_key = #k_ty;
                            type #lookup_value = #v_ty;
                            #[allow(non_snake_case)]
                            mod #lookup_module {
                                // Resolve user paths in the enclosing module, including super:: paths.
                                use super::*;

                                impl #impl_generics stdlib::PackedMap<#lookup_key, #lookup_value> for #field_model_name<__S>
                                where #lookup_value: stdlib::Retrieve<__S> {
                                    fn get_value(&self, key: &#lookup_key) -> Option<#lookup_value> {
                                        stdlib::ReadStorage::__get(&self.ctx, self.base_path.push_element(key))
                                    }
                                }
                            }

                            impl #impl_generics stdlib::IndexScan<#k_ty> for #field_model_name<__S> {
                                type Storage = __S;

                                fn __index_bucket(&self, index_id: u8, bucket: &[&[u8]]) -> stdlib::KeyRange<#k_ty, __S> {
                                    let bucket = self.index_path.push_interned(index_id).push_raw_elements(bucket);
                                    stdlib::KeyRange::new(self.ctx.clone(), bucket, ..)
                                }
                            }

                            // The typed per-index lookup methods are default methods on the
                            // value's `#index_trait` (generated by its `Indexed` derive); the
                            // field model inherits them by implementing the primitives above.
                            impl #impl_generics #index_trait<#k_ty> for #field_model_name<__S> {}
                        });

                        Ok(quote! {
                            pub fn #field_name(&self) -> #field_model_name<__S> {
                                #field_model_name {
                                    base_path: self.base_path.push_interned(#field_id),
                                    index_path: self.base_path.push_interned(#idx_marker_id),
                                    ctx: self.ctx.clone(),
                                }
                            }
                        })
                    }
                } else if utils::is_deque_type(field_ty) {
                    let v_ty = get_deque_type(field_ty)?;
                    let field_model_name = Ident::new(&format!("{}{}{}Model", type_name, field_name.to_string().to_pascal_case(), write_prefix), field.span());
                    let vi = value_item(write, &v_ty, field.span())?;
                    let item_ty = &vi.item_ty;

                    // `get`/`front`/`back`/`iter` yield the VALUE for a leaf element, or
                    // the value MODEL for a struct/enum element (a subtree), like `Map`.
                    // `pop_*` always returns an owned value (materialized via the model's
                    // `load()` for non-leaf elements, since the entry is then deleted).
                    let (get_body, iter_body) = if vi.is_primitive {
                        (
                            quote! { stdlib::deque::get::<_, #v_ty>(&self.ctx, &self.base_path, pos) },
                            quote! {
                                let ctx = self.ctx.clone();
                                let base = self.base_path.clone();
                                let n = stdlib::deque::len(&ctx, &base);
                                (0..n).filter_map(move |i| stdlib::deque::get::<_, #v_ty>(&ctx, &base, i))
                            },
                        )
                    } else {
                        let vm = vi.model_ty.as_ref().unwrap();
                        (
                            quote! {
                                let h = stdlib::deque::head(&self.ctx, &self.base_path);
                                if pos >= stdlib::deque::tail(&self.ctx, &self.base_path).wrapping_sub(h) {
                                    None
                                } else {
                                    Some(#vm::<__S>::new(self.ctx.clone(), stdlib::deque::entry_path(&self.base_path, h.wrapping_add(pos))))
                                }
                            },
                            quote! {
                                let ctx = self.ctx.clone();
                                let base = self.base_path.clone();
                                let h = stdlib::deque::head(&ctx, &base);
                                let n = stdlib::deque::len(&ctx, &base);
                                (0..n).map(move |i| #vm::<__S>::new(ctx.clone(), stdlib::deque::entry_path(&base, h.wrapping_add(i))))
                            },
                        )
                    };

                    let mutators = if write {
                        let (pop_front_body, pop_back_body) = if vi.is_primitive {
                            (
                                quote! { stdlib::deque::pop_front::<_, #v_ty>(&self.ctx, &self.base_path) },
                                quote! { stdlib::deque::pop_back::<_, #v_ty>(&self.ctx, &self.base_path) },
                            )
                        } else {
                            let vm = vi.model_ty.as_ref().unwrap();
                            (
                                quote! {
                                    let h = stdlib::deque::head(&self.ctx, &self.base_path);
                                    if h == stdlib::deque::tail(&self.ctx, &self.base_path) {
                                        return None;
                                    }
                                    let entry = stdlib::deque::entry_path(&self.base_path, h);
                                    let value = #vm::<__S>::new(self.ctx.clone(), entry.clone()).load();
                                    stdlib::WriteStorage::__delete(&self.ctx, &entry);
                                    stdlib::deque::set_head(&self.ctx, &self.base_path, h.wrapping_add(1));
                                    Some(value)
                                },
                                quote! {
                                    let t = stdlib::deque::tail(&self.ctx, &self.base_path);
                                    if stdlib::deque::head(&self.ctx, &self.base_path) == t {
                                        return None;
                                    }
                                    let pos = t.wrapping_sub(1);
                                    let entry = stdlib::deque::entry_path(&self.base_path, pos);
                                    let value = #vm::<__S>::new(self.ctx.clone(), entry.clone()).load();
                                    stdlib::WriteStorage::__delete(&self.ctx, &entry);
                                    stdlib::deque::set_tail(&self.ctx, &self.base_path, pos);
                                    Some(value)
                                },
                            )
                        };
                        quote! {
                            pub fn push_back(&self, value: #v_ty) {
                                stdlib::deque::push_back(&self.ctx, &self.base_path, value)
                            }

                            pub fn push_front(&self, value: #v_ty) {
                                stdlib::deque::push_front(&self.ctx, &self.base_path, value)
                            }

                            pub fn pop_front(&self) -> Option<#v_ty> {
                                #pop_front_body
                            }

                            pub fn pop_back(&self) -> Option<#v_ty> {
                                #pop_back_body
                            }

                            /// Overwrite position `pos` (0 = front). Returns false if out of bounds.
                            pub fn set(&self, pos: u64, value: #v_ty) -> bool {
                                stdlib::deque::set(&self.ctx, &self.base_path, pos, value)
                            }
                        }
                    } else {
                        quote! {}
                    };

                    special_models.push(quote! {
                        pub struct #field_model_name<__S> {
                            pub base_path: stdlib::KeyPath,
                            ctx: alloc::rc::Rc<__S>,
                        }

                        // Manual Clone: a derive would demand `__S: Clone` for the
                        // `Rc<__S>` field, which the handles needn't satisfy.
                        impl<__S> Clone for #field_model_name<__S> {
                            fn clone(&self) -> Self {
                                Self { base_path: self.base_path.clone(), ctx: self.ctx.clone() }
                            }
                        }

                        impl #impl_generics #field_model_name<__S> {
                            pub fn len(&self) -> u64 {
                                stdlib::deque::len(&self.ctx, &self.base_path)
                            }

                            pub fn is_empty(&self) -> bool {
                                self.len() == 0
                            }

                            /// Element at relative position `pos` (0 = front).
                            pub fn get(&self, pos: u64) -> Option<#item_ty> {
                                #get_body
                            }

                            pub fn front(&self) -> Option<#item_ty> {
                                self.get(0)
                            }

                            pub fn back(&self) -> Option<#item_ty> {
                                let n = self.len();
                                if n == 0 { None } else { self.get(n - 1) }
                            }

                            pub fn iter(&self) -> impl Iterator<Item = #item_ty> {
                                #iter_body
                            }

                            pub fn load(&self) -> Deque<#v_ty> {
                                Deque::new(&[])
                            }

                            #mutators
                        }
                    });

                    Ok(quote! {
                        pub fn #field_name(&self) -> #field_model_name<__S> {
                            #field_model_name { base_path: self.base_path.push_interned(#field_id), ctx: self.ctx.clone() }
                        }
                    })
                } else if utils::is_option_type(field_ty) {
                    let inner_ty = get_option_inner_type(field_ty)?;
                    let base_path = quote! { self.base_path.push_interned(#field_id) };
                    if utils::is_primitive_type(&inner_ty) {
                        Ok(quote! {
                            pub fn #field_name(&self) -> Option<#inner_ty> {
                                let base_path = #base_path;
                                let variant = stdlib::ReadStorage::__get_keys::<alloc::string::String>(&self.ctx, &base_path).next();
                                match variant.as_deref() {
                                    None | Some("none") => None,
                                    Some("some") => stdlib::ReadStorage::__get(&self.ctx, base_path.push("some")),
                                    _ => panic!("Invalid Option storage tag"),
                                }
                            }
                        })
                    } else {
                        let inner_model_ty = get_model_ident(write, &inner_ty, field.span())?;
                        let (load, ret_ty) = (quote! {}, quote! { #inner_model_ty<__S> });
                        Ok(quote! {
                            pub fn #field_name(&self) -> Option<#ret_ty> {
                                let base_path = #base_path;
                                let variant = stdlib::ReadStorage::__get_keys::<alloc::string::String>(&self.ctx, &base_path).next();
                                match variant.as_deref() {
                                    None | Some("none") => None,
                                    Some("some") => Some(#inner_model_ty::<__S>::new(self.ctx.clone(), base_path.push("some"))#load),
                                    _ => panic!("Invalid Option storage tag"),
                                }
                            }
                        })
                    }
                } else if utils::is_primitive_type(field_ty) {
                    Ok(quote! {
                        pub fn #field_name(&self) -> #field_ty {
                            stdlib::ReadStorage::__get(&self.ctx, self.base_path.push_interned(#field_id)).unwrap()
                        }
                    })
                } else {
                    let field_model_ty = get_model_ident(write, field_ty, field.span())?;
                    Ok(quote! {
                        pub fn #field_name(&self) -> #field_model_ty<__S> {
                            #field_model_ty::<__S>::new(self.ctx.clone(), self.base_path.push_interned(#field_id))
                        }
                    })
                }
            }).collect::<Result<Vec<_>>>()?;

            // A field's current stored value, as the read/write model exposes it:
            // a primitive getter yields the value; a non-primitive (e.g. enum)
            // getter yields a model, so `.load()` it. The value index entries are
            // built from — shared by the read model's `__index_entries` and the
            // in-place setters' reconcile (for fields they don't themselves change).
            let current_value = |field: &Ident| -> Result<TokenStream> {
                let ty = index_decl::field_type(fields, field);
                // Presence-only buckets need no payload read; predicates compare
                // actual enum values, not the models returned by Option getters.
                let predicate_field = decls
                    .iter()
                    .any(|decl| decl.when.as_ref().is_some_and(|p| &p.field == field));
                if predicate_field
                    && utils::is_option_type(ty)
                    && !utils::is_primitive_type(&get_option_inner_type(ty)?)
                {
                    Ok(quote! { self.#field().map(|value| value.load()) })
                } else if utils::is_primitive_type(ty) || utils::is_option_type(ty) {
                    Ok(quote! { self.#field() })
                } else {
                    Ok(quote! { self.#field().load() })
                }
            };

            let setters = if write {
                fields
                    .named
                    .iter()
                    .enumerate()
                    .map(|(field_idx, field)| {
                        let field_name = field.ident.as_ref().unwrap();
                        let field_id = field_idx as u8;
                        let field_ty = &field.ty;
                        let set_field_name =
                            Ident::new(&format!("set_{}", field_name), field_name.span());
                        let setter = quote! {
                            pub fn #set_field_name(&self, value: #field_ty) {
                                stdlib::WriteStorage::__set(&self.ctx, self.base_path.push_interned(#field_id), value);
                            }
                        };

                        // Every index this field participates in, as a bucket, a sort
                        // field, OR a covering `include` field. Setting it must
                        // reconcile all of them: a `by`/`sort` change MOVES the member
                        // (delete+add), while an `include`-only change keeps the same
                        // leaf and rewrites its projection in place (apply_index_diff's
                        // third pass). Omitting `include` here is the bug where an
                        // in-place setter on a covered field leaves the leaf projection
                        // stale, so `.values()` returns pre-update data. The changed
                        // field uses `old`/`new`; every other participating field is
                        // read at its current value. Empty ⇒ a plain write.
                        let relevant: Vec<&IndexDecl> = decls
                            .iter()
                            .filter(|d| {
                                d.by.iter().any(|b| b == field_name)
                                    || d.sort.as_ref() == Some(field_name)
                                    || d.include.iter().any(|i| i == field_name)
                                    || d.when.as_ref().is_some_and(|p| &p.field == field_name)
                            })
                            .collect();
                        let participates = !relevant.is_empty();
                        let reconcile = if participates {
                            // Read every OTHER participating field once; the changed
                            // field uses the `old`/`new` locals, so neither the two
                            // entry sides nor two indexes sharing a field re-read it.
                            let others: Vec<&Ident> =
                                index_decl::referenced_fields(relevant.iter().copied())
                                    .into_iter()
                                    .filter(|f| *f != field_name)
                                    .collect();
                            let hoists = others.iter().map(|f| {
                                let local = idx_local(f);
                                let read = current_value(f)?;
                                Ok(quote! { let #local = #read; })
                            }).collect::<Result<Vec<_>>>()?;
                            let value_old = |g: &Ident| {
                                if g == field_name {
                                    quote! { old }
                                } else {
                                    let local = idx_local(g);
                                    quote! { #local }
                                }
                            };
                            let value_new = |g: &Ident| {
                                if g == field_name {
                                    quote! { new }
                                } else {
                                    let local = idx_local(g);
                                    quote! { #local }
                                }
                            };
                            let old_entries = index_decl::index_entries(&relevant, &value_old);
                            let new_entries = index_decl::index_entries(&relevant, &value_new);
                            quote! {
                                if let Some((index_root, index_key)) = &self.index_binding {
                                    #(#hoists)*
                                    stdlib::apply_index_diff(
                                        &self.ctx, index_root, index_key,
                                        &#old_entries,
                                        &#new_entries,
                                    );
                                }
                            }
                        } else {
                            quote! {}
                        };

                        if utils::is_map_type(field_ty) || utils::is_deque_type(field_ty) {
                            Ok(quote! {})
                        } else if utils::is_primitive_type(field_ty) {
                            let update_field_name = Ident::new(&format!("update_{}", field_name), field_name.span());
                            let try_update_field_name = Ident::new(&format!("try_update_{}", field_name), field_name.span());
                            // A participating field's in-place write must read the old
                            // value to diff it; a non-participating `set` has nothing
                            // to reconcile, so it skips the read. `update`/`try_update`
                            // already read-modify-write, so they fold the reconcile in
                            // (empty for non-participating fields).
                            let set_fn = if participates {
                                quote! {
                                    pub fn #set_field_name(&self, value: #field_ty) {
                                        let path = self.base_path.push_interned(#field_id);
                                        let old: #field_ty = stdlib::ReadStorage::__get(&self.ctx, path.clone()).unwrap();
                                        let new = value;
                                        #reconcile
                                        stdlib::WriteStorage::__set(&self.ctx, path, new);
                                    }
                                }
                            } else {
                                setter
                            };
                            Ok(quote! {
                                #set_fn

                                pub fn #update_field_name(&self, f: impl Fn(#field_ty) -> #field_ty) {
                                    let path = self.base_path.push_interned(#field_id);
                                    let old: #field_ty = stdlib::ReadStorage::__get(&self.ctx, path.clone()).unwrap();
                                    let new = f(old.clone());
                                    #reconcile
                                    stdlib::WriteStorage::__set(&self.ctx, path, new);
                                }

                                pub fn #try_update_field_name(&self, f: impl Fn(#field_ty) -> Result<#field_ty, crate::error::Error>) -> Result<(), crate::error::Error> {
                                    let path = self.base_path.push_interned(#field_id);
                                    let old: #field_ty = stdlib::ReadStorage::__get(&self.ctx, path.clone()).unwrap();
                                    let new = f(old.clone())?;
                                    #reconcile
                                    stdlib::WriteStorage::__set(&self.ctx, path, new);
                                    Ok(())
                                }
                            })
                        } else if participates && utils::is_option_type(field_ty) {
                            let old_value = current_value(field_name)?;
                            Ok(quote! {
                                pub fn #set_field_name(&self, value: #field_ty) {
                                    let path = self.base_path.push_interned(#field_id);
                                    let old = #old_value;
                                    let new = value;
                                    #reconcile
                                    stdlib::WriteStorage::__set(&self.ctx, path, new);
                                }
                            })
                        } else if participates {
                            // Participating non-primitive field (a storage enum). Read
                            // the old value through its model (live, via `ctx`) to
                            // reconcile every index it buckets, then write. Its value
                            // must be `IndexKey` — a storage enum keys by its
                            // discriminant via the `Storage` derive.
                            let v_model_ty = get_model_ident(true, field_ty, field.span())?;
                            Ok(quote! {
                                pub fn #set_field_name(&self, value: #field_ty) {
                                    let path = self.base_path.push_interned(#field_id);
                                    let old = #v_model_ty::<__S>::new(self.ctx.clone(), path.clone()).load();
                                    let new = value;
                                    #reconcile
                                    stdlib::WriteStorage::__set(&self.ctx, path, new);
                                }
                            })
                        } else {
                            Ok(setter)
                        }
                    })
                    .collect::<Result<Vec<_>>>()?
            } else {
                Vec::new()
            };

            let load_fields = fields
                .named
                .iter()
                .map(|field| {
                    let field_name = field.ident.as_ref().unwrap();
                    let field_ty = &field.ty;

                    if utils::is_map_type(field_ty) {
                        Ok(quote! {
                            #field_name: self.#field_name().load()
                        })
                    } else if utils::is_option_type(field_ty) {
                        let inner_ty = get_option_inner_type(field_ty)?;
                        if utils::is_primitive_type(&inner_ty) {
                            Ok(quote! {
                                #field_name: self.#field_name()
                            })
                        } else {
                            let load = quote! { .map(|p| p.load()) };
                            Ok(quote! {
                                #field_name: self.#field_name()#load
                            })
                        }
                    } else if utils::is_primitive_type(field_ty) {
                        Ok(quote! {
                            #field_name: self.#field_name()
                        })
                    } else {
                        Ok(quote! {
                            #field_name: self.#field_name().load()
                        })
                    }
                })
                .collect::<Result<Vec<_>>>()?;

            // Write model: an optional binding to the owning Map (`#idx`
            // root + this entry's key), injected by the field model's `get` via
            // `with_index`; indexed-field setters consult it to keep the index in
            // step.
            let (binding_field, binding_init, with_index_method) = if write {
                (
                    quote! {
                        index_binding: Option<(stdlib::KeyPath, alloc::vec::Vec<u8>)>,
                    },
                    quote! { index_binding: None, },
                    quote! {
                        pub fn with_index(mut self, index_root: stdlib::KeyPath, index_key: alloc::vec::Vec<u8>) -> Self {
                            self.index_binding = Some((index_root, index_key));
                            self
                        }
                    },
                )
            } else {
                (quote! {}, quote! {}, quote! {})
            };

            // Read model: recompute a value's index entries from ONLY its indexed
            // fields (via getters), so the field model can diff against the prior
            // value without loading the whole struct. Goes through the shared
            // `index_decl::index_entry`, so it matches what `Indexed::index_entries`
            // wrote. Works for WIT values too — they get the index declarations
            // injected by `contract!`'s `indexed = "..."`.
            let index_reader = if !write {
                // Read each referenced field once (a field shared by two indexes
                // would otherwise be read per index), then build entries from the
                // locals.
                let hoists = index_decl::referenced_fields(&decls)
                    .into_iter()
                    .map(|f| {
                        let local = idx_local(f);
                        let read = current_value(f)?;
                        Ok(quote! { let #local = #read; })
                    })
                    .collect::<Result<Vec<_>>>()?;
                let value_for = |f: &Ident| {
                    let local = idx_local(f);
                    quote! { #local }
                };
                let pushes = decls
                    .iter()
                    .map(|decl| index_decl::index_push(decl, &value_for));
                quote! {
                    pub fn __index_entries(&self) -> alloc::vec::Vec<stdlib::IndexEntry> {
                        #(#hoists)*
                        let mut entries = alloc::vec::Vec::new();
                        #(#pushes)*
                        entries
                    }
                }
            } else {
                quote! {}
            };

            let proc_props = if write {
                quote! {
                    model: #read_only_model_name<__S::View>,
                }
            } else {
                quote! {}
            };

            let proc_prelude = if write {
                quote! {
                    let view_storage = stdlib::HasViewStorage::view_storage(&*ctx);
                }
            } else {
                quote! {}
            };

            let proc_assigns = if write {
                quote! {
                    model: #read_only_model_name::new(alloc::rc::Rc::new(view_storage), base_path.clone()),
                }
            } else {
                quote! {}
            };

            let proc_impls = if write {
                quote! {
                    impl<__S: stdlib::HasViewStorage> core::ops::Deref for #model_name<__S> {
                        type Target = #read_only_model_name<__S::View>;

                        fn deref(&self) -> &Self::Target {
                            &self.model
                        }
                    }
                }
            } else {
                quote! {}
            };

            let result = quote! {
                pub struct #model_name #struct_generics {
                    pub base_path: stdlib::KeyPath,
                    ctx: alloc::rc::Rc<__S>,
                    #binding_field
                    #proc_props
                }

                // Cross-type references (a value model naming another type's
                // model in type or constructor position) go through this alias,
                // so the referrer never needs to know the target's shape — an
                // enum model may drop the parameter (see `generate_enum`).
                #[doc(hidden)]
                pub type #alias_name<__S> = #model_name<__S>;

                impl #impl_generics #model_name<__S> {
                    pub fn new(ctx: alloc::rc::Rc<__S>, base_path: stdlib::KeyPath) -> Self {
                        #proc_prelude
                        Self {
                            base_path: base_path.clone(),
                            ctx,
                            #binding_init
                            #proc_assigns
                        }
                    }

                    #with_index_method

                    #index_reader

                    #(#getters)*

                    #(#setters)*

                    pub fn load(&self) -> #type_name {
                        #type_name {
                            #(#load_fields,)*
                        }
                    }
                }

                #proc_impls

                #(#special_models)*
            };

            Ok(result)
        }
        _ => Err(Error::new(
            type_name.span(),
            "Model derive only supports structs with named fields",
        )),
    }
}

pub fn generate_enum(data_enum: &DataEnum, type_name: &Ident, write: bool) -> Result<TokenStream> {
    let write_prefix = if write { "Write" } else { "" };
    let model_name = Ident::new(
        &format!("{}{}Model", type_name, write_prefix),
        type_name.span(),
    );
    let alias_name = Ident::new(
        &format!("__{}{}ModelFor", type_name, write_prefix),
        type_name.span(),
    );

    // Enum models are UNIFORMLY generic over the storage handle: payload
    // models hold the handle, and the hidden `__Phantom` variant,
    // uninstantiable via `!`, keeps `__S` used even for unit-only
    // enums (an unused parameter is E0392; a parameter-dropping alias is
    // E0091, so conditional genericity would force every cross-type referrer
    // to know each enum's shape).
    let enum_generics = if write {
        quote! { <__S: stdlib::HasViewStorage> }
    } else {
        quote! { <__S> }
    };
    let impl_generics = if write {
        quote! { <__S: stdlib::ReadStorage + stdlib::WriteStorage + stdlib::HasViewStorage + 'static> }
    } else {
        quote! { <__S: stdlib::ReadStorage + 'static> }
    };
    let phantom_variant = quote! {
        #[doc(hidden)]
        __Phantom(core::marker::PhantomData<__S>, !),
    };
    let phantom_load_arm = quote! { Self::__Phantom(_, i) => match *i {}, };

    let model_variants: Result<Vec<_>> = data_enum
        .variants
        .iter()
        .map(|variant| {
            let variant_ident = &variant.ident;
            match &variant.fields {
                Fields::Unit => Ok(quote! { #variant_ident }),
                Fields::Unnamed(fields) if fields.unnamed.len() == 1 => {
                    let inner_ty = &fields.unnamed[0].ty;
                    if utils::is_primitive_type(inner_ty) {
                        Ok(quote! { #variant_ident(#inner_ty) })
                    } else {
                        let inner_model_ty =
                            get_model_ident(write, inner_ty, variant.ident.span())?;
                        Ok(quote! { #variant_ident(#inner_model_ty<__S>) })
                    }
                }
                _ => Err(Error::new(
                    variant.ident.span(),
                    "Model derive only supports unit or single-field tuple variants",
                )),
            }
        })
        .collect();

    let model_variants = model_variants?;

    // Variant paths use the same declaration-order id as Store.
    let numbered = utils::numbered_variants(data_enum, type_name.span())?;

    let new_arms = numbered.iter().map(|&(variant_id, variant)| {
        let variant_ident = &variant.ident;
        let arm_idx = variant_id;

        match &variant.fields {
            Fields::Unit => Ok(quote! {
                #arm_idx => #model_name::#variant_ident
            }),
            Fields::Unnamed(fields) if fields.unnamed.len() == 1 => {
                let inner_ty = &fields.unnamed[0].ty;
                if utils::is_primitive_type(inner_ty) {
                    Ok(quote! {
                        #arm_idx => #model_name::#variant_ident(stdlib::ReadStorage::__get(&ctx, base_path.push_interned(#variant_id)).unwrap())
                    })
                } else {
                    let inner_model_ty = get_model_ident(write, inner_ty, variant.ident.span())?;
                    Ok(quote! {
                        #arm_idx => #model_name::#variant_ident(#inner_model_ty::<__S>::new(ctx.clone(), base_path.push_interned(#variant_id)))
                    })
                }
            }
            _ => unreachable!(),
        }
    }).collect::<Result<Vec<_>>>()?;

    let load_arms = data_enum.variants.iter().map(|variant| {
        let variant_ident = &variant.ident;
        match &variant.fields {
            Fields::Unit => quote! {
                #model_name::#variant_ident => #type_name::#variant_ident
            },
            Fields::Unnamed(fields) => {
                let inner_ty = &fields.unnamed[0].ty;
                if utils::is_primitive_type(inner_ty) {
                    quote! {
                        #model_name::#variant_ident(inner) => #type_name::#variant_ident(inner.clone())
                    }
                } else {
                    quote! {
                        #model_name::#variant_ident(inner) => #type_name::#variant_ident(inner.load())
                    }
                }
            }
            _ => unreachable!(),
        }
    }).collect::<Vec<_>>();

    Ok(quote! {
        pub enum #model_name #enum_generics {
            #(#model_variants,)*
            #phantom_variant
        }

        #[doc(hidden)]
        pub type #alias_name<__S> = #model_name<__S>;

        impl #impl_generics #model_name<__S> {
            pub fn new(ctx: alloc::rc::Rc<__S>, base_path: stdlib::KeyPath) -> Self {
                let variant = stdlib::ReadStorage::__get_keys::<stdlib::Interned>(&ctx, &base_path).next();
                variant.map(|stdlib::Interned(__idx)| match __idx {
                        #(#new_arms,)*
                        _ => {
                            panic!("Invalid enum storage tag")
                        }
                    })
                    .unwrap()
            }

            pub fn load(&self) -> #type_name {
                match self {
                    #(#load_arms,)*
                    #phantom_load_arm
                }
            }

            // No-op index hooks so an enum value model satisfies the same shape the
            // merged `Map` codegen calls on any non-primitive value. Enums declare no
            // `#[index]` (`HAS_INDEXES` is false), so these are never reached at
            // runtime — they only need to type-check.
            pub fn with_index(self, _index_root: stdlib::KeyPath, _index_key: alloc::vec::Vec<u8>) -> Self {
                self
            }

            pub fn __index_entries(&self) -> alloc::vec::Vec<stdlib::IndexEntry> {
                alloc::vec::Vec::new()
            }
        }
    })
}

/// The `<Value>Index` lookup trait generated by the value type's `Indexed`
/// derive — named from the value type's last path segment, matching the derive.
fn index_trait_ident(ty: &Type, span: Span) -> Result<Ident> {
    if let Type::Path(type_path) = ty {
        type_path
            .path
            .segments
            .last()
            .map(|segment| Ident::new(&format!("{}Index", segment.ident), span))
            .ok_or_else(|| Error::new(span, "Expected a named type for an indexed Map value"))
    } else {
        Err(Error::new(
            span,
            "Expected a named type for an indexed Map value",
        ))
    }
}

/// The accessor element type for a collection value `v_ty`: the value itself for a
/// leaf (`u64`, `Vec<u8>`, …), or the value MODEL (`<V>Model`/`<V>WriteModel`) for a
/// struct/enum. Both model kinds share `new(ctx, path)` + `load()`, so callers
/// construct and materialize them uniformly. Centralizes the primitive-vs-model
/// dispatch shared by `Map` and `Deque`.
struct ValueItem {
    is_primitive: bool,
    /// The inner accessor type: `#v_ty` (leaf) or the value-model ident (struct/enum).
    item_ty: TokenStream,
    /// The value-model ident, for a struct/enum value (used to `::new(...)`/`load()`).
    model_ty: Option<Ident>,
}

fn value_item(write: bool, v_ty: &Type, span: Span) -> Result<ValueItem> {
    if utils::is_primitive_type(v_ty) {
        Ok(ValueItem {
            is_primitive: true,
            item_ty: quote! { #v_ty },
            model_ty: None,
        })
    } else {
        let model = get_model_ident(write, v_ty, span)?;
        Ok(ValueItem {
            is_primitive: false,
            item_ty: quote! { #model<__S> },
            model_ty: Some(model),
        })
    }
}

/// The ALIAS ident (`__<T><Write>ModelFor`) for a referenced type's model, not
/// the model name itself: the alias always takes one storage parameter — the
/// target's derive drops it there when its model is non-generic (unit-only
/// enums) — so referring code can write `#ident<__S>` (type position) and
/// `#ident::<__S>::new(...)` (expression) without knowing the target's shape.
fn get_model_ident(write: bool, ty: &Type, span: Span) -> Result<Ident> {
    if let Type::Path(type_path) = ty {
        type_path
            .path
            .segments
            .last()
            .map(|segment| {
                Ident::new(
                    &format!(
                        "__{}{}ModelFor",
                        segment.ident,
                        if write { "Write" } else { "" }
                    ),
                    span,
                )
            })
            .ok_or_else(|| Error::new(span, "Expected a named type for variant field"))
    } else {
        Err(Error::new(span, "Expected a named type for variant field"))
    }
}

/// The `arity` angle-bracketed type arguments of a `name<...>` type, matched on the
/// path's last segment (e.g. `Map<K, V>` → `[K, V]`). Errors if `ty` isn't that shape.
fn type_args(ty: &Type, name: &str, arity: usize) -> Result<Vec<Type>> {
    if let Type::Path(type_path) = ty
        && let Some(segment) = type_path.path.segments.last()
        && segment.ident == name
        && let PathArguments::AngleBracketed(args) = &segment.arguments
    {
        let tys: Vec<Type> = args
            .args
            .iter()
            .filter_map(|a| match a {
                GenericArgument::Type(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        if tys.len() == arity {
            return Ok(tys);
        }
    }
    Err(Error::new(ty.span(), format!("Expected {name}<...> type")))
}

fn get_option_inner_type(ty: &Type) -> Result<Type> {
    Ok(type_args(ty, "Option", 1)?.swap_remove(0))
}

fn get_map_types(ty: &Type) -> Result<(Type, Type)> {
    let mut tys = type_args(ty, "Map", 2)?;
    let v_ty = tys.swap_remove(1);
    let k_ty = tys.swap_remove(0);
    Ok((k_ty, v_ty))
}

fn get_deque_type(ty: &Type) -> Result<Type> {
    Ok(type_args(ty, "Deque", 1)?.swap_remove(0))
}
