#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf, absolute};

use anyhow::{Context, Result, bail, ensure};

pub(crate) const IGNORED: &[&str] = &[".git", "target", ".build-cache", "__pycache__"];

// Metadata can name not-yet-generated targets. Resolve existing symlinks while
// retaining missing suffixes, as the original effective-manifest projection did.
pub(crate) fn resolve(path: &Path) -> Result<PathBuf> {
    resolve_inner(path, &mut BTreeSet::new())
}
fn resolve_inner(path: &Path, links: &mut BTreeSet<PathBuf>) -> Result<PathBuf> {
    let mut result = PathBuf::new();
    for component in absolute(path)?.components() {
        match component {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            other => {
                result.push(other);
                match result.canonicalize() {
                    Ok(path) => result = path,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        match fs::symlink_metadata(&result) {
                            Ok(metadata) if metadata.file_type().is_symlink() => {
                                let link = result.clone();
                                ensure!(links.insert(link.clone()), "cyclic metadata symlink");
                                let target = link
                                    .parent()
                                    .context("invalid symlink parent")?
                                    .join(fs::read_link(&link)?);
                                result = resolve_inner(&target, links)?;
                                links.remove(&link);
                            }
                            Ok(_) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                            Err(error) => return Err(error.into()),
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
    Ok(result)
}

// Prune excluded subtrees before following symlinks. Track ancestors per
// branch so two paths to the same directory keep their distinct identities.
pub(crate) fn files(
    directory: &Path,
    root: &Path,
    ignored: &[&str],
    excluded: &[&str],
) -> Result<Vec<PathBuf>> {
    let root = root.canonicalize()?;
    let skip = |path: &Path| {
        ignored
            .iter()
            .any(|name| path.file_name().is_some_and(|file| file == *name))
            || excluded
                .iter()
                .any(|prefix| path.starts_with(root.join(prefix)))
    };
    let mut result = Vec::new();
    visit(directory, &root, &skip, &mut BTreeSet::new(), &mut result)?;
    Ok(result)
}

fn visit(
    directory: &Path,
    root: &Path,
    skip: &impl Fn(&Path) -> bool,
    ancestors: &mut BTreeSet<PathBuf>,
    result: &mut Vec<PathBuf>,
) -> Result<()> {
    let resolved = directory
        .canonicalize()
        .with_context(|| format!("resolve source directory {}", directory.display()))?;
    ensure!(
        resolved.starts_with(root),
        "local source escapes its graph root: {}",
        directory.display()
    );
    ensure!(
        ancestors.insert(resolved.clone()),
        "cyclic local source directory: {}",
        directory.display()
    );
    let mut entries = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort();
    for path in entries {
        if skip(&path) {
            continue;
        }
        ensure!(
            path.canonicalize()?.starts_with(root),
            "local source escapes its graph root: {}",
            path.display()
        );
        if path.is_dir() {
            visit(&path, root, skip, ancestors, result)?;
        } else if path.is_file() {
            result.push(path);
        } else {
            bail!("unsupported local source entry: {}", path.display());
        }
    }
    ancestors.remove(&resolved);
    Ok(())
}

#[cfg(test)]
pub(crate) fn local_manifest(root: &Path, name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    ensure!(
        path.file_name().is_some_and(|file| file == "Cargo.toml")
            && path
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "invalid recorded manifest {name}"
    );
    let path = root.join(path).canonicalize()?;
    ensure!(path.starts_with(root), "manifest escapes root: {name}");
    Ok(path)
}

#[cfg(test)]
pub(crate) fn compare(
    expected: &BTreeMap<String, String>,
    actual: &BTreeMap<String, String>,
) -> Result<()> {
    for path in expected.keys().chain(actual.keys()) {
        ensure!(
            expected.get(path) == actual.get(path),
            "stale source inventory at {path}"
        );
    }
    Ok(())
}
