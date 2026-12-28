// Reuse the node's canonical definition decoder without linking the node
// or resolving its dependency graph in the isolated tooling test suite.
#[allow(dead_code)]
#[path = "../../indexer/src/protocol/canonical_codec.rs"]
mod canonical_codec;
#[allow(dead_code)]
#[path = "../../indexer/src/protocol/identity.rs"]
pub(crate) mod identity;
#[allow(dead_code)]
#[path = "../../indexer/src/protocol/migration_work.rs"]
mod migration_work;
