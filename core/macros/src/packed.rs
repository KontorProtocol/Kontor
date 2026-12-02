use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{Attribute, Data, DeriveInput, Error, Fields, FieldsNamed, Ident, Result};

pub fn known_layout(label: &str) -> bool {
    label == "packed"
}

/// Both the combined and the standalone derives must agree about the root leaf.
pub fn fields(input: &DeriveInput) -> Result<Option<&FieldsNamed>> {
    let mut layouts = input.attrs.iter().filter(|a| a.path().is_ident("storage"));
    let layout = layouts.next();
    if let Some(extra) = layouts.next() {
        return Err(Error::new_spanned(extra, "duplicate storage layout"));
    }
    if let Data::Enum(data) = &input.data {
        for variant in &data.variants {
            reject_attr(
                &variant.attrs,
                "storage",
                "storage layout belongs on a record",
            )?;
            for field in &variant.fields {
                reject_attr(
                    &field.attrs,
                    "storage",
                    "storage layout belongs on a record",
                )?;
            }
        }
    }
    if let Data::Struct(data) = &input.data {
        for field in &data.fields {
            reject_attr(
                &field.attrs,
                "storage",
                "storage layout belongs on the record",
            )?;
        }
    }
    let Some(layout) = layout else {
        return Ok(None);
    };
    let label: Ident = layout.parse_args()?;
    if !known_layout(&label.to_string()) {
        return Err(Error::new_spanned(
            label,
            "unknown storage layout; expected packed",
        ));
    }
    let Data::Struct(data) = &input.data else {
        return Err(Error::new_spanned(
            layout,
            "packed storage requires a named record",
        ));
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(Error::new_spanned(
            layout,
            "packed storage requires named fields",
        ));
    };
    if fields.named.is_empty() || !input.generics.params.is_empty() {
        return Err(Error::new_spanned(
            layout,
            "packed storage requires a nonempty, nongeneric record",
        ));
    }
    reject_attr(
        &input.attrs,
        "index",
        "packed records cannot declare indexes",
    )?;
    for field in &fields.named {
        reject_attr(
            &field.attrs,
            "index",
            "packed fields cannot declare indexes",
        )?;
    }
    Ok(Some(fields))
}

fn reject_attr(attrs: &[Attribute], name: &str, message: &str) -> Result<()> {
    if let Some(attr) = attrs.iter().find(|attr| attr.path().is_ident(name)) {
        return Err(Error::new_spanned(attr, message));
    }
    Ok(())
}

pub fn store(name: &Ident, fields: &FieldsNamed) -> TokenStream {
    let encode = fields.named.iter().map(|f| {
        let field = f.ident.as_ref().unwrap();
        quote! { stdlib::PackedField::encode_field(&value.#field, &mut bytes); }
    });
    quote! {
        impl<__S: stdlib::WriteStorage + ?Sized> stdlib::Store<__S> for #name {
            const STORES_ROOT: bool = true;
            fn __set(ctx: &alloc::rc::Rc<__S>, path: stdlib::KeyPath, value: Self) {
                let mut bytes = alloc::vec::Vec::new();
                #(#encode)*
                ctx.__set_list_u8(&path, bytes);
            }
        }
    }
}

pub fn model(input: &DeriveInput, fields: &FieldsNamed) -> TokenStream {
    let name = &input.ident;
    let vis = &input.vis;
    let read = format_ident!("{}Model", name);
    let write = format_ident!("{}WriteModel", name);
    let read_alias = format_ident!("__{}ModelFor", name);
    let write_alias = format_ident!("__{}WriteModelFor", name);
    // Use synthetic bindings: fields named 'rest' or 'bytes' are valid.
    let locals: Vec<_> = (0..fields.named.len())
        .map(|i| format_ident!("field_{}", i))
        .collect();
    let decode = fields.named.iter().zip(&locals).map(|(f, local)| {
        let ty = &f.ty;
        quote! { let (#local, rest) = <#ty as stdlib::PackedField>::decode_field(rest).expect("invalid packed record"); }
    });
    let names = fields.named.iter().map(|f| f.ident.as_ref().unwrap());
    quote! {
        impl<__S: stdlib::ReadStorage + ?Sized> stdlib::Retrieve<__S> for #name {
            fn __get(ctx: &alloc::rc::Rc<__S>, path: stdlib::KeyPath) -> Option<Self> {
                let bytes = ctx.__get_list_u8(&path)?;
                let rest = bytes.as_slice();
                #(#decode)*
                assert!(rest.is_empty(), "trailing packed record bytes");
                Some(Self { #(#names: #locals),* })
            }
        }
        #vis type #read<__S> = stdlib::PackedModel<__S, #name>;
        #vis type #write<__S> = stdlib::PackedModel<__S, #name>;
        #[doc(hidden)] #vis type #read_alias<__S> = #read<__S>;
        #[doc(hidden)] #vis type #write_alias<__S> = #write<__S>;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_quote;

    #[test]
    fn rejects_shapes_and_attributes_that_do_not_have_a_packed_layout() {
        let inputs: [DeriveInput; 9] = [
            parse_quote!(
                #[storage(packed)]
                struct Empty {}
            ),
            parse_quote!(
                #[storage(packed)]
                struct Tuple(u64);
            ),
            parse_quote!(
                #[storage(packed)]
                enum Variant {
                    A,
                }
            ),
            parse_quote!(
                #[storage(packed)]
                struct Generic<T> {
                    a: T,
                }
            ),
            parse_quote!(
                #[storage(packed)]
                #[storage(packed)]
                struct Duplicate {
                    a: u64,
                }
            ),
            parse_quote!(
                #[storage(other)]
                struct Unknown {
                    a: u64,
                }
            ),
            parse_quote!(
                #[storage(packed)]
                #[index(a)]
                struct Indexed {
                    a: u64,
                }
            ),
            parse_quote!(
                #[storage(packed)]
                struct IndexedField {
                    #[index]
                    a: u64,
                }
            ),
            parse_quote!(
                struct Outer {
                    #[storage(packed)]
                    a: u64,
                }
            ),
        ];
        for input in &inputs {
            assert!(fields(input).is_err(), "{}", input.ident);
        }
    }
}
