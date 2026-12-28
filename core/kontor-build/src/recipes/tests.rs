use super::*;
use std::os::unix::fs::symlink;
use tempfile::tempdir;

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_owned()
}
fn copy_manifests(root: &Path) -> Result<()> {
    for directory in ["pulley-first", "pulley-second", "consensus-first"] {
        let path = Path::new("protocol-bundles").join(directory);
        fs::create_dir_all(root.join(&path))?;
        for name in ["Cargo.toml", "Cargo.lock"] {
            fs::copy(
                repository().join(&path).join(name),
                root.join(&path).join(name),
            )?;
        }
    }
    Ok(())
}

#[test]
fn prelaunch_executors_share_sources_without_changing_historical_fixtures() -> Result<()> {
    let managed = executor_graphs(Some("managed-node"))?;
    let legacy = executor_graphs(Some("legacy-qualification"))?;
    assert_eq!(managed["first"].source_root, ".");
    assert_eq!(managed["first"].source_snapshot, None);
    assert_eq!(managed["observer"].source_root, ".");
    assert_eq!(
        legacy["first"].source_snapshot.as_deref(),
        Some(K3_SNAPSHOT)
    );
    assert_ne!(
        managed["first"].source_snapshot,
        legacy["first"].source_snapshot
    );
    assert!(executor_graphs(Some("unknown")).is_err());
    assert!(
        consensus_graphs()
            .values()
            .all(|graph| graph.version.is_none() && graph.revision.is_none())
    );
    let proof = proof_graphs();
    assert_eq!(proof["first"].directory, "pulley-first");
    assert_eq!(proof["second"].directory, "pulley-second");
    assert_eq!(proof["second"].lift_rate, 513);
    assert_eq!(current_executors()["second"].lift_rate, 512);
    assert_eq!(managed["first"].revision, managed["observer"].revision);
    assert_eq!(managed["first"].version, managed["observer"].version);
    assert!(
        managed
            .values()
            .all(|graph| graph.explicit_wasmtime_namespace)
    );
    assert!(
        legacy
            .values()
            .all(|graph| !graph.explicit_wasmtime_namespace)
    );
    assert_ne!(legacy["first"].revision, legacy["second"].revision);
    Ok(())
}

#[test]
fn retained_root_requires_canonical_spelling_containment_and_exact_inventory() -> Result<()> {
    let dir = tempdir()?;
    let outside = tempdir()?;
    fs::create_dir(dir.path().join("retained"))?;
    symlink(outside.path(), dir.path().join("escape"))?;
    let mut graph = current_executors().remove("first").unwrap();
    for spelling in [
        "",
        "../outside",
        "/tmp",
        "./retained",
        "retained/",
        "retained//child",
        "retained/../child",
        "escape",
    ] {
        graph.source_root = spelling.into();
        assert!(
            graph_root(dir.path(), &graph).is_err(),
            "accepted {spelling}"
        );
    }
    graph.source_root = "retained".into();
    let root = dir.path().join("retained");
    fs::write(root.join("source.rs"), "pub fn retained() {}")?;
    fs::write(
        root.join("snapshot.json"),
        serde_json::to_vec(
            &json!({"files":{"source.rs":{"sha256":sha256(&root.join("source.rs"))?}}}),
        )?,
    )?;
    graph.source_snapshot = Some(sha256(&root.join("snapshot.json"))?);
    assert_eq!(graph_root(dir.path(), &graph)?, root.canonicalize()?);
    fs::write(root.join("source.rs"), "changed")?;
    assert!(graph_root(dir.path(), &graph).is_err());
    Ok(())
}

#[test]
fn retired_versions_and_native_suffixes_stay_reserved_without_archived_files() -> Result<()> {
    let dir = tempdir()?;
    copy_manifests(dir.path())?;
    let graphs = proof_graphs();
    verify_reservations(dir.path(), &graphs)?;
    for version in [
        "51.0.0-dev",
        "51.0.0+dev",
        "51.0.0-kontor.1",
        "51.0.0+kontor.1",
        "51.0.0-kontor.2",
        "51.0.0+kontor.2",
    ] {
        let mut changed = graphs.clone();
        changed.get_mut("second").unwrap().version = Some(version.into());
        assert!(
            verify_reservations(dir.path(), &changed)
                .unwrap_err()
                .to_string()
                .contains("reserved Wasmtime")
        );
    }
    Ok(())
}

#[test]
fn active_proof_manifest_pins_reject_substitution() -> Result<()> {
    let dir = tempdir()?;
    copy_manifests(dir.path())?;
    let graphs = proof_graphs();
    for graph in graphs.values() {
        let manifest = dir
            .path()
            .join("protocol-bundles")
            .join(&graph.directory)
            .join("Cargo.toml");
        let original = fs::read_to_string(&manifest)?;
        for (before, after) in [
            (graph.revision.as_deref().unwrap(), "0".repeat(40)),
            (graph.version.as_deref().unwrap(), "51.0.0-kontor.99".into()),
        ] {
            fs::write(&manifest, original.replace(before, &after))?;
            assert!(
                verify_reservations(dir.path(), &graphs)
                    .unwrap_err()
                    .to_string()
                    .contains("wrong immutable identity")
            );
        }
        fs::write(manifest, original)?;
    }
    Ok(())
}

#[test]
fn current_recipe_inputs_preserve_executor_and_proof_identity_separation() -> Result<()> {
    let root = repository();
    let proof = proof_graphs();
    let executor = current_executors();
    let consensus = consensus_graphs();
    assert_eq!(consensus.keys().collect::<Vec<_>>(), ["first"]);
    for graphs in [&proof, &executor, &consensus] {
        verify_reservations(&root, graphs)?;
        for label in graphs.keys() {
            let report = json!({"graph":label,"identity":identity(&root, label, graphs)?});
            verify_identity(&root, &report, graphs)?;
            if graphs[label].kind == Kind::Consensus {
                assert_eq!(report["identity"]["kind"], "consensus");
                assert!(report["identity"].get("wasmtime_version").is_none());
                assert!(report["identity"].get("execution").is_none());
            }
        }
    }
    let report = json!({"graph":"first","identity":identity(&root, "first", &executor)?});
    assert!(verify_identity(&root, &report, &proof).is_err());
    let mut mixed = proof;
    mixed.insert("executor".into(), executor["first"].clone());
    verify_reservations(&root, &mixed)?;
    // Only the retained executor still shares the first proof's Wasmtime version.
    let mut retained = retained_executors().remove("first").unwrap();
    assert_eq!(retained.version, mixed["first"].version);
    retained.explicit_wasmtime_namespace = true;
    mixed.insert("retained".into(), retained);
    verify_reservations(&root, &mixed)?;
    mixed
        .get_mut("retained")
        .unwrap()
        .explicit_wasmtime_namespace = false;
    let error = verify_reservations(&root, &mixed).unwrap_err();
    assert!(error.to_string().contains("reserved Wasmtime version"));
    Ok(())
}

#[test]
fn relocated_recipe_uses_retained_inputs_and_ignores_live_manifest() -> Result<()> {
    let dir = tempdir()?;
    let root = dir.path();
    let mut graph = current_executors().remove("first").unwrap();
    graph.source_root = "retained/k3".into();
    let frozen = root.join(&graph.source_root);
    let relative = Path::new("protocol-bundles").join(&graph.directory);
    for destination in [root, frozen.as_path()] {
        fs::create_dir_all(destination.join(&relative))?;
        for name in ["Cargo.toml", "Cargo.lock"] {
            fs::copy(
                repository().join(&relative).join(name),
                destination.join(&relative).join(name),
            )?;
        }
    }
    let graphs = Graphs::from([("first".into(), graph)]);
    let report = json!({"graph":"first", "identity":identity(root, "first", &graphs)?});
    fs::write(
        root.join(&relative).join("Cargo.toml"),
        "new observer manifest",
    )?;
    verify_identity(root, &report, &graphs)?;
    assert!(verify_identity(root, &report, &current_executors()).is_err());
    fs::write(
        frozen.join(relative).join("Cargo.lock"),
        "changed retained lock",
    )?;
    assert!(verify_identity(root, &report, &graphs).is_err());
    Ok(())
}

#[test]
fn identities_bind_all_execution_fields_and_manifest_bytes() -> Result<()> {
    let dir = tempdir()?;
    copy_manifests(dir.path())?;
    let graphs = proof_graphs();
    let expected = identity(dir.path(), "first", &graphs)?;
    let report = json!({"graph":"first", "identity":expected});
    verify_identity(dir.path(), &report, &graphs)?;
    for key in [
        "directory",
        "source_root",
        "source_snapshot",
        "wasmtime_revision",
        "wasmtime_version",
        "manifest_sha256",
        "lock_sha256",
        "lift_rate",
    ] {
        let mut changed = report.clone();
        changed["identity"][key] = json!("substituted");
        assert!(verify_identity(dir.path(), &changed, &graphs).is_err());
    }
    for key in execution().as_object().unwrap().keys() {
        let mut changed = report.clone();
        changed["identity"]["execution"]
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert!(verify_identity(dir.path(), &changed, &graphs).is_err());
    }
    let mut relabelled = report.clone();
    relabelled["graph"] = json!("second");
    assert!(verify_identity(dir.path(), &relabelled, &graphs).is_err());
    fs::write(
        dir.path().join("protocol-bundles/pulley-first/Cargo.lock"),
        "substituted",
    )?;
    assert!(verify_identity(dir.path(), &report, &graphs).is_err());
    Ok(())
}

#[test]
fn active_node_manifests_share_the_pinned_consensus_revision() -> Result<()> {
    let root = repository();
    let workspace: Toml = toml::from_str(&fs::read_to_string(root.join("core/Cargo.toml"))?)?;
    let shared = &workspace["workspace"]["dependencies"];
    for manifest in [
        "core/indexer/Cargo.toml",
        "protocol-bundles/node/Cargo.toml",
    ] {
        let dependencies = dependencies(&root.join(manifest))?;
        let mut engines = 0;
        for (name, value) in dependencies.as_table().unwrap() {
            let value = if value.get("workspace").and_then(Toml::as_bool) == Some(true) {
                shared.get(name).context("workspace dependency missing")?
            } else {
                value
            };
            if !value
                .get("package")
                .and_then(Toml::as_str)
                .is_some_and(|name| name.starts_with("arc-malachite"))
            {
                continue;
            }
            engines += 1;
            assert_eq!(
                value.get("git").and_then(Toml::as_str),
                Some("https://github.com/KontorProtocol/malachite"),
                "{manifest}: {name}"
            );
            assert_eq!(
                value.get("rev").and_then(Toml::as_str),
                Some(MALACHITE_REVISION),
                "{manifest}: {name}"
            );
            assert_eq!(
                value.get("version").and_then(Toml::as_str),
                Some(format!("={MALACHITE_VERSION}").as_str()),
                "{manifest}: {name}"
            );
        }
        assert!(engines > 0, "{manifest} has no consensus dependencies");
    }
    Ok(())
}

#[test]
fn consensus_pins_require_engine_roots_and_reject_vm_dependency() -> Result<()> {
    let dir = tempdir()?;
    copy_manifests(dir.path())?;
    let manifest = dir
        .path()
        .join("protocol-bundles/consensus-first/Cargo.toml");
    verify_consensus_manifest(&manifest)?;
    let original = fs::read_to_string(&manifest)?;
    for (before, after) in [
        (MALACHITE_REVISION, "substituted"),
        (
            "https://github.com/KontorProtocol/malachite",
            "https://other.invalid/repo",
        ),
        ("=0.9.0-kontor.1", "0.9.0"),
        ("package = \"arc-malachitebft-app-channel\"", "package = 42"),
    ] {
        fs::write(&manifest, original.replacen(before, after, 1))?;
        assert!(verify_consensus_manifest(&manifest).is_err());
    }
    for text in [
        "[dependencies]\n",
        "[dependencies]\nwasmtime='51'\n",
        "[dependencies]\nplain='1'\n",
    ] {
        fs::write(&manifest, text)?;
        assert!(verify_consensus_manifest(&manifest).is_err());
    }
    Ok(())
}

#[test]
fn observations_require_both_exact_resolved_engines() -> Result<()> {
    let graphs = proof_graphs();
    let items: Vec<_> = graphs
        .iter()
        .map(|(name, graph)| {
            let mut value = execution();
            value["graph"] = json!(name);
            value["lift_rate"] = json!(graph.lift_rate);
            value
        })
        .collect();
    let log = |items: &[Value]| {
        items
            .iter()
            .map(|value| format!("KONTOR_VM_ATTESTATION {value}\n"))
            .collect::<String>()
    };
    assert_eq!(verify_engine_observations(&log(&items))?, items);
    assert!(verify_engine_observations(&log(&items[..1])).is_err());
    let mut duplicate = items.clone();
    duplicate.push(items[0].clone());
    assert_eq!(verify_engine_observations(&log(&duplicate))?, duplicate);
    for field in execution().as_object().unwrap().keys() {
        let mut changed = items.clone();
        changed[1].as_object_mut().unwrap().remove(field);
        assert!(
            verify_engine_observations(&log(&changed)).is_err(),
            "missing {field}"
        );
    }
    for (field, value) in [
        ("target", json!("native")),
        ("lift_rate", json!(512)),
        ("guest_concurrency", json!(0)),
        ("max_wasm_stack", json!(524288.0)),
        ("extra", json!(true)),
    ] {
        let mut changed = items.clone();
        changed[1][field] = value;
        assert!(
            verify_engine_observations(&log(&changed)).is_err(),
            "accepted {field}"
        );
    }
    Ok(())
}
