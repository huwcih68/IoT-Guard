use shared_core::{analyze, Config, Event};

#[test]
fn late_peer_and_older_local_traffic_keep_owner_ids_and_trust() {
    let local = Event {
        ts: 12000,
        src: "10.0.0.5".into(),
        dst: "10.0.0.6".into(),
        mac: Some("00:11:22:33:44:55".into()),
        dst_mac: Some("00:11:22:33:44:66".into()),
        bytes: 45,
        proto: "udp".into(),
        kind: "packet".into(),
        ..Default::default()
    };
    let previous = analyze(std::slice::from_ref(&local), &Config::default());
    let config = Config {
        trusted: previous.event_devices[0].clone(),
        ..Config::default()
    };
    let earlier = Event {
        ts: 3000,
        ..local.clone()
    };
    let peer = Event {
        ts: 1000,
        mac: None,
        src: "10.0.0.7".into(),
        dst: "203.0.113.13".into(),
        ..local.clone()
    };
    let current = analyze(&[local, peer, earlier], &config);
    assert_eq!(current.event_devices[0], previous.event_devices[0]);
    assert_eq!(current.event_devices[2], previous.event_devices[0]);
    assert_eq!(current.devices.len(), 3);
    assert_eq!(
        current
            .alerts
            .iter()
            .filter(|a| a.rule == "IOT-001")
            .count(),
        1
    );
    for owner in &config.trusted {
        let d = current.devices.iter().find(|d| &d.id == owner).unwrap();
        assert_eq!(d.first, 3000);
        assert!(current.windows.iter().any(|w| &w.device == owner));
    }
}
