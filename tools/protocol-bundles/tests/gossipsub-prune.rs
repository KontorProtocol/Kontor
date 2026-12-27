// Append to the upstream graft_prune tests to access private backoff state.
#[test]
fn test_handle_prune_ignores_unknown_topics_without_backoff() {
    let (mut gs, peers, _, topics) = DefaultBehaviourTestBuilder::default()
        .peer_no(1)
        .topics(vec![String::from("joined")])
        .to_subscribe(true)
        .create_network();
    let joined = topics[0].clone();
    gs.mesh
        .insert(joined.clone(), peers.iter().cloned().collect());
    let unknown = [
        Topic::new("unknown-a").hash(),
        Topic::new("unknown-b").hash(),
    ];

    let mut prune_data = unknown
        .iter()
        .cloned()
        .map(|topic| (topic, vec![], Some(3600)))
        .collect::<Vec<_>>();
    prune_data.push((joined.clone(), vec![], Some(3600)));
    gs.handle_prune(&peers[0], prune_data);

    for topic in unknown {
        assert!(gs.backoffs.get_backoff_time(&topic, &peers[0]).is_none());
    }
    assert!(gs.backoffs.get_backoff_time(&joined, &peers[0]).is_some());
    assert!(!gs.mesh.get(&joined).unwrap().contains(&peers[0]));
}
