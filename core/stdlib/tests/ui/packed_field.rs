extern crate alloc;
use stdlib::{Storage, StorageRoot};

#[derive(Clone, Storage)]
#[storage(packed)]
struct Unsupported {
    name: String,
}

#[derive(StorageRoot)]
#[storage(packed)]
struct Root {
    value: u64,
}

fn main() {}
