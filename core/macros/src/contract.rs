use darling::FromMeta;
use heck::{ToPascalCase, ToSnakeCase};
use proc_macro2::TokenStream;
use quote::{ToTokens, quote};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::Ident;
use wit_parser::{Resolve, Type, TypeDefKind, TypeId, TypeOwner, WorldId};
use wit_validator::Validator;

use crate::index_decl::IndexPredicate;
use crate::remap::REMAPPED_BUILT_INS;
use crate::{packed, pagination};

/// The world every contract's WIT declares. Also the prefix of a fully-qualified
/// wit-bindgen selector for a type declared directly in that world.
const WORLD: &str = "root";

#[derive(FromMeta)]
pub struct Config {
    name: String,
    path: Option<String>,
    /// Secondary-index declarations on WIT records used as `Map` values.
    /// Semicolon-separated entries, each
    /// `record: name [by field…] [sort field] [include field…] [when matches!(field, Pattern)]` (kebab-case, as in the
    /// WIT); `record: field` is sugar for a single-field index. `include` marks a
    /// covering index (those fields are projected into the index leaf). E.g.
    /// ```text
    /// indexed = "
    ///   agreement-data: active;
    ///   challenge-data: status;
    ///   challenge-data: due by status sort deadline-height;
    /// "
    /// ```
    /// `contract!` injects the matching struct-level `#[index(...)]` on each record
    /// (via wit-bindgen's `additional_type_attributes`); the index machinery is folded
    /// into `#[derive(Storage)]`, which every indexed record receives (indexed ⊂
    /// storage). `by`/`sort` fields are mapped to the generated snake_case Rust
    /// field names. `when` is last and uses Rust names inside `matches!`.
    indexed: Option<String>,
    storage: Option<String>,
}

/// Translate one `name [by field…] [sort field] [include field…]` entry (the part
/// after `record:`), parsed with each field's role preserved (validation treats
/// them differently: `by`/`sort` must be scalar; `include` only needs a
/// projectable `KeyElement`, so e.g. `list<u8>` is fine there). Field names are
/// held snake_case, as the generated Rust idents the rendered attribute uses.
struct IndexDeclSpec {
    /// The index name; for the single-token sugar (`record: field`) this IS the
    /// bucket field.
    name: String,
    by: Vec<String>,
    sort: Option<String>,
    include: Vec<String>,
    when: Option<IndexPredicate>,
}

impl IndexDeclSpec {
    /// Render as the Rust struct-level attribute string
    /// `#[index(name, by = …, sort = …, include = (…))]`.
    fn render(&self) -> String {
        let mut args = self.name.clone();
        match self.by.as_slice() {
            [] => {}
            [one] => args.push_str(&format!(", by = {one}")),
            many => args.push_str(&format!(", by = ({})", many.join(", "))),
        }
        if let Some(sort) = &self.sort {
            args.push_str(&format!(", sort = {sort}"));
        }
        if !self.include.is_empty() {
            args.push_str(&format!(", include = ({})", self.include.join(", ")));
        }
        if let Some(when) = &self.when {
            args.push_str(&format!(", when = {}", when.to_token_stream()));
        }
        format!("#[index({args})]")
    }
}

fn index_attr(spec: &str) -> IndexDeclSpec {
    const KEYWORDS: &[&str] = &["by", "sort", "include", "when"];
    let mut tokens = spec.split_whitespace().peekable();
    let name = tokens
        .next()
        .unwrap_or_else(|| panic!("`indexed` entry is missing an index name: {spec:?}"))
        .to_snake_case();
    let mut by: Vec<String> = Vec::new();
    let mut sort: Option<String> = None;
    let mut include: Vec<String> = Vec::new();
    let mut when = None;
    while let Some(keyword) = tokens.next() {
        match keyword {
            "by" => {
                while let Some(field) = tokens.next_if(|t| !KEYWORDS.contains(t)) {
                    by.push(field.to_snake_case());
                }
                if by.is_empty() {
                    panic!("`by` needs at least one field in indexed entry: {spec:?}");
                }
            }
            "sort" => {
                let field = tokens
                    .next()
                    .unwrap_or_else(|| panic!("`sort` needs a field in indexed entry: {spec:?}"));
                sort = Some(field.to_snake_case());
            }
            "include" => {
                while let Some(field) = tokens.next_if(|t| !KEYWORDS.contains(t)) {
                    include.push(field.to_snake_case());
                }
                if include.is_empty() {
                    panic!("`include` needs at least one field in indexed entry: {spec:?}");
                }
            }
            "when" => {
                let expression = tokens.collect::<Vec<_>>().join(" ");
                when = Some(syn::parse_str(&expression).unwrap_or_else(|error| {
                    panic!("invalid `when` in indexed entry {spec:?}: {error}")
                }));
                break;
            }
            other => {
                panic!(
                    "unexpected `{other}` in indexed entry (expected `by`/`sort`/`include`/`when`): {spec:?}"
                )
            }
        }
    }
    IndexDeclSpec {
        name,
        by,
        sort,
        include,
        when,
    }
}

/// Parse the `indexed` spec into record (kebab wit name) -> its parsed index
/// declarations, in declared order. BTreeMap keeps everything downstream
/// deterministic across runs.
fn parse_indexed(indexed: Option<&str>) -> BTreeMap<String, Vec<IndexDeclSpec>> {
    let mut by_record: BTreeMap<String, Vec<IndexDeclSpec>> = BTreeMap::new();
    for entry in indexed.unwrap_or_default().split(';') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (record, rest) = entry.split_once(':').unwrap_or_else(|| {
            panic!(
                "`indexed` entry must be `record: name [by field] [sort field] [include field…]`: {entry:?}"
            )
        });
        by_record
            .entry(record.trim().to_string())
            .or_default()
            .push(index_attr(rest.trim()));
    }
    by_record
}

/// The contract's own world in the resolve.
fn root_world(resolve: &Resolve) -> WorldId {
    resolve
        .worlds
        .iter()
        .find(|(_, w)| w.name == WORLD)
        .map(|(id, _)| id)
        .unwrap_or_else(|| panic!("WIT does not declare a `{WORLD}` world"))
}

/// Named types declared directly in the contract's world (aliases created by
/// `use` included — callers discriminate on kind).
fn world_types(resolve: &Resolve, world: WorldId) -> BTreeMap<String, TypeId> {
    resolve
        .types
        .iter()
        .filter(|(_, td)| td.owner == TypeOwner::World(world))
        .filter_map(|(id, td)| td.name.clone().map(|n| (n, id)))
        .collect()
}

/// The kebab name of the definition a field/payload type resolves to (through
/// alias links), for validation messages; None for unnamed shapes.
fn resolved_kind<'a>(resolve: &'a Resolve, ty: &Type) -> Option<&'a TypeDefKind> {
    let mut ty = *ty;
    loop {
        match ty {
            Type::Id(id) => match &resolve.types[id].kind {
                TypeDefKind::Type(inner) => ty = *inner,
                other => return Some(other),
            },
            _ => return None,
        }
    }
}

/// Validate one `indexed` record's declarations against the WIT: the record
/// exists in the world, is a record, and every referenced field exists with a
/// shape its role supports — `by`/`sort` (and the single-token sugar's name)
/// must be scalar; `include` fields only need to be projectable (`KeyElement`),
/// so lists like `list<u8>` are fine there. This is what turns the old "cryptic
/// trait error"/unresolvable-`<ty>Kind` failures into real messages.
fn validate_indexed_record(
    resolve: &Resolve,
    world: &BTreeMap<String, TypeId>,
    record: &str,
    specs: &[IndexDeclSpec],
) {
    let id = *world.get(record).unwrap_or_else(|| {
        panic!("`indexed` names `{record}`, but the world declares no type with that name")
    });
    let TypeDefKind::Record(rec) = &resolve.types[id].kind else {
        panic!("`indexed` target `{record}` is not a record")
    };
    // Fields in WIT are kebab; the parsed specs hold the generated snake names —
    // compare through the same conversion the DSL applied.
    let fields: BTreeMap<String, &Type> = rec
        .fields
        .iter()
        .map(|f| (f.name.to_snake_case(), &f.ty))
        .collect();

    let lookup = |field: &str| -> &Type {
        fields.get(field).unwrap_or_else(|| {
            panic!(
                "`indexed` on `{record}` references field `{field}`, but the record's \
                 fields are: {:?}",
                fields.keys().collect::<Vec<_>>()
            )
        })
    };
    // Composite/container shapes can't be index keys — reject with the
    // record/field named instead of letting the derive produce an opaque trait
    // error. `include` permits lists (projected as `KeyElement` bytes).
    let check = |field: &str, allow_list: bool| {
        // Option participates in indexes (none/some discriminant bucketing,
        // Option<KeyElement> sort keys) — validate the inner shape instead.
        let mut ty = lookup(field);
        if let Some(TypeDefKind::Option(inner)) = resolved_kind(resolve, ty) {
            ty = inner;
        }
        if let Some(kind) = resolved_kind(resolve, ty) {
            let bad = match kind {
                TypeDefKind::Record(_) => Some("a record"),
                TypeDefKind::List(_) if !allow_list => Some("a list"),
                TypeDefKind::Tuple(_) => Some("a tuple"),
                TypeDefKind::Option(_) => Some("a nested option"),
                TypeDefKind::Result(_) => Some("a result"),
                TypeDefKind::Flags(_) => Some("flags"),
                _ => None,
            };
            if let Some(shape) = bad {
                panic!(
                    "`indexed` on `{record}` uses field `{field}`, which is {shape} — \
                     index key fields must be scalar (numbers, strings, bools, enums, or \
                     built-in identity types)"
                );
            }
        }
    };

    for spec in specs {
        if let Some(predicate) = &spec.when {
            lookup(&predicate.field.to_string());
        }
        // The derive defaults the bucket to `name` whenever `by` is absent —
        // even with `sort`/`include` present — so validate it in that case too.
        if spec.by.is_empty() {
            check(&spec.name, false);
        }
        for field in &spec.by {
            check(field, false);
        }
        if let Some(sort) = &spec.sort {
            check(sort, false);
        }
        for field in &spec.include {
            check(field, true);
        }
    }
}

fn is_byte(resolve: &Resolve, ty: Type) -> bool {
    match ty {
        Type::U8 => true,
        Type::Id(id) => match resolve.types[id].kind {
            TypeDefKind::Type(inner) => is_byte(resolve, inner),
            _ => false,
        },
        _ => false,
    }
}

/// WIT data can cross calls without having a persistent representation. In
/// particular, variable-length lists are response data; only bytes are scalar
/// storage values. Follow aliases and nested records before deriving Storage.
fn supports_storage(resolve: &Resolve, ty: Type) -> bool {
    let Type::Id(id) = ty else { return true };
    match &resolve.types[id].kind {
        TypeDefKind::Type(inner) | TypeDefKind::Option(inner) => supports_storage(resolve, *inner),
        TypeDefKind::List(inner) => is_byte(resolve, *inner),
        TypeDefKind::Record(record) => record
            .fields
            .iter()
            .all(|f| supports_storage(resolve, f.ty)),
        TypeDefKind::Variant(variant) => variant
            .cases
            .iter()
            .all(|c| c.ty.is_none_or(|ty| supports_storage(resolve, ty))),
        TypeDefKind::Enum(_) => true,
        _ => false,
    }
}

fn packed_records<'a>(
    resolve: &Resolve,
    world: &BTreeMap<String, TypeId>,
    indexed: &BTreeMap<String, Vec<IndexDeclSpec>>,
    storage: Option<&'a str>,
) -> BTreeSet<&'a str> {
    let mut targets = BTreeSet::new();
    for entry in storage
        .unwrap_or_default()
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (target, layout) = entry
            .split_once(':')
            .expect("storage entry must be record: layout");
        let target = target.trim();
        assert!(
            packed::known_layout(layout.trim()),
            "unknown storage layout `{layout}` for `{target}`"
        );
        assert!(
            targets.insert(target),
            "duplicate storage declaration for `{target}`"
        );
        let id = world
            .get(target)
            .unwrap_or_else(|| panic!("unknown storage target `{target}` in root world"));
        let TypeDefKind::Record(record) = &resolve.types[*id].kind else {
            panic!("packed storage target `{target}` must be a record declared in root");
        };
        assert!(
            !indexed.contains_key(target),
            "packed record `{target}` cannot declare indexes"
        );
        assert!(
            !record.fields.is_empty(),
            "packed record `{target}` must have fields"
        );
        for field in &record.fields {
            assert!(
                packed_scalar(resolve, field.ty),
                "unsupported packed field `{target}.{}`",
                field.name
            );
        }
    }
    targets
}

fn packed_scalar(resolve: &Resolve, ty: Type) -> bool {
    match ty {
        Type::Bool | Type::U32 | Type::S32 | Type::U64 | Type::S64 => true,
        Type::Id(id) => {
            let td = &resolve.types[id];
            if let TypeDefKind::Type(inner) = td.kind {
                return packed_scalar(resolve, inner);
            }
            matches!(td.name.as_deref(), Some("integer" | "decimal"))
                && matches!(td.owner, TypeOwner::Interface(i) if resolve.id_of(i).as_deref() == Some("kontor:built-in/numbers-types"))
        }
        _ => false,
    }
}

fn type_attr_options(
    resolve: &Resolve,
    indexed: Option<&str>,
    storage: Option<&str>,
) -> TokenStream {
    let by_record = parse_indexed(indexed);
    let world_named = world_types(resolve, root_world(resolve));
    let packed = packed_records(resolve, &world_named, &by_record, storage);
    for (record, specs) in &by_record {
        validate_indexed_record(resolve, &world_named, record, specs);
        assert!(
            supports_storage(resolve, Type::Id(world_named[record])),
            "`indexed` target `{record}` contains a list without a persistent storage representation"
        );
    }

    let mut type_pairs = Vec::new();
    for (id, td) in &resolve.types {
        if !matches!(
            td.kind,
            TypeDefKind::Record(_) | TypeDefKind::Variant(_) | TypeDefKind::Enum(_)
        ) || !supports_storage(resolve, Type::Id(id))
        {
            continue;
        }
        let Some(name) = &td.name else { continue };
        let owner = match td.owner {
            TypeOwner::World(world) => resolve.worlds[world].name.clone(),
            TypeOwner::Interface(interface) => {
                let Some(owner) = resolve.id_of(interface) else {
                    continue;
                };
                if REMAPPED_BUILT_INS
                    .iter()
                    .any(|(name, _)| owner == format!("kontor:built-in/{name}"))
                {
                    continue;
                }
                owner
            }
            TypeOwner::None => continue,
        };
        let selector = format!("{owner}/{name}");
        let mut attrs = vec![quote! { #[derive(stdlib::Storage)] }];
        if td.owner == TypeOwner::World(root_world(resolve)) {
            if packed.contains(name.as_str()) {
                attrs.push(quote! { #[storage(packed)] });
            }
            for spec in by_record.get(name).into_iter().flatten() {
                attrs.push(
                    spec.render()
                        .parse::<TokenStream>()
                        .expect("generated index attribute parses"),
                );
            }
        }
        type_pairs.push(quote! { #selector: [ #(#attrs)* ], });
    }
    quote! { additional_type_attributes: { #(#type_pairs)* }, }
}

pub fn generate(config: Config) -> TokenStream {
    let name = Ident::from_string(&config.name.to_pascal_case()).unwrap();
    let abs_path = Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .canonicalize()
        .expect("Failed to canonicalize manifest directory")
        .join(config.path.unwrap_or("wit".to_string()));
    if !abs_path.exists() {
        panic!("Path does not exist: {}", abs_path.display());
    }

    let mut resolve = Resolve::new();
    resolve
        .push_dir(&abs_path)
        .unwrap_or_else(|e| panic!("Failed to parse WIT at {}: {}", abs_path.display(), e));

    let result = Validator::validate_resolve(&resolve);
    if result.has_errors() {
        let error_messages: Vec<String> =
            result.errors.iter().map(|e| format!("  - {}", e)).collect();
        panic!(
            "WIT validation failed for {}:\n{}",
            abs_path.display(),
            error_messages.join("\n")
        );
    }

    let path = abs_path.to_string_lossy().to_string();
    let type_attrs = type_attr_options(
        &resolve,
        config.indexed.as_deref(),
        config.storage.as_deref(),
    );
    let pagination_bindings = pagination::local_bindings(&resolve).expect("validated pagination");

    // Same twin-family guard as import!: a built-in interface missing from the
    // with: block below regenerates per-crate; data types there would silently
    // twin the shared family (resources can't reach signatures — validator).
    for (_, td) in resolve.types.iter() {
        let TypeOwner::Interface(iface_id) = td.owner else {
            continue;
        };
        let iface = &resolve.interfaces[iface_id];
        let in_built_in = iface.package.is_some_and(|p| {
            let name = &resolve.packages[p].name;
            name.namespace == "kontor" && name.name == "built-in"
        });
        if in_built_in
            && td.name.is_some()
            && !matches!(td.kind, TypeDefKind::Type(_) | TypeDefKind::Resource)
            && !iface
                .name
                .as_deref()
                .is_some_and(|n| REMAPPED_BUILT_INS.iter().any(|(r, _)| *r == n))
        {
            panic!(
                "built-in interface `{}` owns data type `{}` but is not in contract!'s \
                 with: block — add it (generated once in built-in-types) or its types \
                 will be generated twice",
                iface.name.as_deref().unwrap_or("?"),
                td.name.as_deref().unwrap_or("?"),
            );
        }
    }

    let with_entries = REMAPPED_BUILT_INS.iter().map(|(name, module)| {
        let key = format!("kontor:built-in/{name}");
        let module: TokenStream = module.parse().expect("static module path parses");
        quote! { #key: #module, }
    });
    let module_aliases = REMAPPED_BUILT_INS.iter().map(|(_, module)| {
        let module: TokenStream = module.parse().expect("static module path parses");
        quote! { use #module; }
    });

    quote! {
        extern crate alloc;

        use alloc::{
            format,
            string::{String, ToString},
            vec::Vec,
        };

        wit_bindgen::generate!({
            world: #WORLD,
            path: #path,
            generate_all,
            generate_unused_types: true,
            // Built-in interfaces come from the shared `built-in-types` crate
            // (generated once, with hand impls); the host bindgen remaps the
            // same interfaces onto the same types.
            with: { #(#with_entries)* },
            additional_derives: [stdlib::Wavey],
            #type_attrs
            export_macro_name: "__export__",
            runtime_path: "stdlib::wit_bindgen::rt",
            sync: true,
        });

        use kontor::built_in::*;
        #[allow(unused_imports)]
        use stdlib::CursorQuery as __CursorQuery;
        #[allow(unused_imports)]
        use built_in_types::error::Error as __PaginationError;
        #[allow(unused_imports)]
        use built_in_types::pagination::CursorRequest as __CursorRequest;
        // Remapped interfaces generate no module here — surface the shared
        // crate's modules under the names the un-remapped generation used.
        #(#module_aliases)*
        use built_in_types::context::{Holder, OutPoint};
        // `ctx.model()` resolves through this trait (implemented by the
        // Root/StorageRoot derive); the anonymous import guarantees it is in
        // scope even in contracts that don't glob-import stdlib.
        #[allow(unused_imports)]
        use stdlib::HasRootModel as _;
        use built_in_types::context_types::{ContractAddressModel, ContractAddressWriteModel};

        type Map<K, V> = stdlib::StorageMap<K, V, context::ProcStorage>;
        type Deque<V> = stdlib::StorageDeque<V, context::ProcStorage>;

        fn BURNER() -> Holder {
            Holder::from_ref(&context::HolderRef::Burner).unwrap()
        }

        fn CORE() -> Holder {
            Holder::from_ref(&context::HolderRef::Core).unwrap()
        }

        // The context storage/identity plumbing (ReadStorage/WriteStorage,
        // HasViewStorage, Holder/Signer identity impls, …) that used to be
        // expanded here now lives ONCE in `built-in-types`, which owns the
        // remapped context wrapper types.

        struct #name;

        impl #name {
            #(#pagination_bindings)*
        }

        __export__!(#name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wit_layout_targets_are_validated_before_type_generation() {
        let mut resolve = Resolve::default();
        resolve
            .push_str(
                "test.wit",
                "package test:layout; world root {
            type amount = s64;
            record small { units: amount, alive: bool }
            record response { items: list<u32> }
            record nested { inner: small }
            variant outcome { missing, found(small) }
        }",
            )
            .unwrap();
        let attrs = type_attr_options(&resolve, None, Some("small: packed;")).to_string();
        assert_eq!(attrs.matches("storage (packed)").count(), 1);
        for entry in [
            "typo: packed",
            "amount: packed",
            "response: packed",
            "nested: packed",
            "outcome: packed",
            "small: split",
            "small: packed; small: packed",
            "small",
        ] {
            assert!(
                std::panic::catch_unwind(|| type_attr_options(&resolve, None, Some(entry)))
                    .is_err(),
                "{entry}"
            );
        }
        assert!(
            std::panic::catch_unwind(|| type_attr_options(
                &resolve,
                Some("small: alive"),
                Some("small: packed")
            ))
            .is_err()
        );
    }

    #[test]
    fn response_lists_do_not_gain_storage_models_through_aliases() {
        let mut resolve = Resolve::default();
        resolve
            .push_str(
                "test.wit",
                r#"
            package test:responses;
            world root {
                record item { id: string }
                type items = list<item>;
                record page { items: items, next: option<string> }
                variant response { page(page), missing }
                record envelope { response: option<response> }
                type byte = u8;
                record stored { bytes: list<byte>, item: item }
            }
        "#,
            )
            .unwrap();
        let types = world_types(&resolve, root_world(&resolve));
        for name in ["item", "stored"] {
            assert!(supports_storage(&resolve, Type::Id(types[name])), "{name}");
        }
        for name in ["items", "page", "response", "envelope"] {
            assert!(!supports_storage(&resolve, Type::Id(types[name])), "{name}");
        }
        let attrs = type_attr_options(&resolve, None, None).to_string();
        assert!(attrs.contains("root/item"));
        assert!(attrs.contains("root/stored"));
        assert!(!attrs.contains("root/page"));
        assert!(!attrs.contains("root/envelope"));
    }
}

#[cfg(test)]
mod index_tests {
    use super::*;
    use crate::index_decl;
    use syn::{Fields, ItemStruct};

    #[test]
    fn wit_index_predicates_use_the_same_parser_as_rust_records() {
        let spec = index_attr(
            "due by owner-id sort deadline-height include amount\nwhen\n matches!(status, Status::Active | Status::Expired)",
        );
        let rendered = spec.render();
        let item: ItemStruct = syn::parse_str(&format!(
            "{rendered} struct Entry {{ owner_id: u64, deadline_height: u64, amount: u64, status: Status }}"
        )).unwrap();
        let Fields::Named(fields) = item.fields else {
            unreachable!()
        };
        let decls = index_decl::parse(&item.attrs, &fields).unwrap();
        assert_eq!(decls[0].when.as_ref().unwrap().field, "status");
        assert_eq!(decls[0].sort.as_ref().unwrap(), "deadline_height");
    }

    #[test]
    #[should_panic(expected = "invalid `when`")]
    fn wit_predicate_rejects_trailing_options() {
        index_attr("due by status when matches!(status, Status::Active) sort deadline");
    }
}
