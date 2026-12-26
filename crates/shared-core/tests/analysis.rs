use shared_core::*;
use std::collections::BTreeSet;

fn packet(ms: i64) -> Event {
    Event {
        ts: ms,
        kind: "packet".into(),
        src: "192.168.1.8".into(),
        dst: "203.0.113.9".into(),
        sport: Some(51000),
        dport: Some(443),
        proto: "tcp".into(),
        bytes: 100,
        mac: Some("00:11:22:33:44:55".into()),
        ..Default::default()
    }
}
fn conn(ms: i64) -> Event {
    Event {
        kind: "conn".into(),
        reply_bytes: Some(200),
        packets: Some(1),
        reply_packets: Some(2),
        duration: Some(0.5),
        state: Some("SF".into()),
        ..packet(ms)
    }
}
fn dns(ms: i64, code: &str) -> Event {
    Event {
        kind: "dns".into(),
        proto: "udp".into(),
        domain: Some("example.test".into()),
        dport: Some(53),
        qtype: Some("A".into()),
        rcode: Some(code.into()),
        ..packet(ms)
    }
}
fn prior(n: i64) -> Vec<Event> {
    (0..n).map(|m| conn(m * 60_000)).collect()
}

#[test]
fn dns_context_separates_observation_from_verdict() {
    let mut rows: Vec<Event> = (0..20)
        .map(|i| Event {
            domain: Some(format!("prefix012345678901234567890123456{i}.test")),
            ..dns(i, "NXDOMAIN")
        })
        .collect();
    for n in 0..5 {
        rows.push(dns(60_000 + 5_000 * n, "NOERROR"));
    }
    rows.push(dns(120_000, "NOERROR"));
    let a = analyze(&rows, &Config::default());
    let minutes: Vec<_> = a.windows.iter().filter(|w| w.seconds == 60).collect();
    assert_eq!(minutes[0].dns_pattern_examples.len(), 3);
    assert!(minutes[0]
        .dns_signals
        .iter()
        .any(|s| s.contains("diversity")));
    assert!(minutes[0]
        .dns_signals
        .iter()
        .any(|s| s.contains("NXDOMAIN")));
    assert!(minutes[1]
        .dns_signals
        .iter()
        .any(|s| s.contains("periodically")));
    assert!(minutes[2].dns_signals.is_empty());
    assert!(!a.alerts.iter().any(|hit| hit.rule == "IOT-010"));
}
fn check(n: u8, events: &[Event], c: &Config) {
    let id = format!("IOT-{n:03}");
    let out = analyze(events, c);
    let Some(hit) = out.alerts.iter().find(|a| a.rule == id) else {
        panic!("Missing {id}: {:?}", out.alerts)
    };
    assert!(!hit.evidence.is_empty() && !hit.action.is_empty());
    assert_eq!(hit.ts, events[hit.event_index].ts);
    assert!(hit.confidence > 0. && hit.confidence <= 1.);
    let mut disabled = c.clone();
    disabled.disabled.push(id.clone());
    assert!(!analyze(events, &disabled)
        .alerts
        .iter()
        .any(|a| a.rule == id));
}

#[test]
fn rule_001_unknown_and_trusted() {
    let input = [packet(0)];
    check(1, &input, &Config::default());
    let id = analyze(&input, &Config::default()).devices[0].id.clone();
    assert!(analyze(
        &input,
        &Config {
            trusted: vec![id],
            ..Default::default()
        }
    )
    .alerts
    .is_empty());
}
#[test]
fn rule_002_upload_kept_out_of_baseline() {
    let mut rows = prior(6);
    rows[5].bytes = 1_000_000;
    check(2, &rows, &Config::default());
    let d = &analyze(&rows, &Config::default()).devices[0];
    assert_eq!(d.profile.samples, 5);
    assert_eq!(d.profile.sent.ewma, Some(100.));
    assert_eq!(d.baseline, "Anomaly Detected");
}
#[test]
fn rule_003_download() {
    let mut rows = prior(6);
    rows[5].reply_bytes = Some(1_000_000);
    check(3, &rows, &Config::default());
}
#[test]
fn rule_004_unfamiliar_peer() {
    let mut rows = prior(6);
    rows[5].dst = "203.0.113.1".into();
    check(4, &rows, &Config::default());
}
#[test]
fn rule_005_query_spike() {
    check(
        5,
        &(0..60).map(|t| dns(t, "NOERROR")).collect::<Vec<_>>(),
        &Config::default(),
    );
}
#[test]
fn rule_006_peer_diversity() {
    check(
        6,
        &(1..31)
            .map(|i| Event {
                dst: format!("203.0.113.{i}"),
                ..packet(i)
            })
            .collect::<Vec<_>>(),
        &Config::default(),
    );
}
#[test]
fn rule_007_unusual_port() {
    check(
        7,
        &[Event {
            dport: Some(23),
            ..packet(0)
        }],
        &Config::default(),
    );
}
#[test]
fn rule_008_unusual_hour() {
    let mut rows = prior(30);
    rows.push(conn(3_600_000));
    check(8, &rows, &Config::default());
}
#[test]
fn rule_009_rejected_flows() {
    check(
        9,
        &vec![
            Event {
                state: Some("REJ".into()),
                ..conn(0)
            };
            10
        ],
        &Config::default(),
    );
}
#[test]
fn rule_010_indicators_normalized_matched_and_grouped() {
    let config = Config {
        indicators: vec![Indicator {
            value: "EXAMPLE.test.".into(),
            confidence: 0.95,
            source: "test list".into(),
        }],
        ..Default::default()
    };
    let rows = [dns(1, "0"), dns(2, "0")];
    check(10, &rows, &config);
    let analysis = analyze(&rows, &config);
    let hit = analysis
        .alerts
        .iter()
        .find(|a| a.rule == "IOT-010")
        .unwrap();
    assert!(hit.evidence.contains("test list"));
    assert_eq!(hit.count, 2);
    assert_eq!(analysis.devices[0].profile.samples, 0);
    assert_eq!(analysis.devices[0].risk_detail.intelligence, Some(95.));
    assert!(!analyze(
        &[Event {
            domain: Some("fakeexample.test".into()),
            ..dns(2, "0")
        }],
        &config
    )
    .alerts
    .iter()
    .any(|a| a.rule == "IOT-010"));
}
#[test]
fn rule_011_binding_conflict_preserves_distinct_devices() {
    let rows = [
        packet(0),
        Event {
            mac: Some("02:00:00:00:00:12".into()),
            ..packet(1)
        },
    ];
    check(11, &rows, &Config::default());
    let a = analyze(&rows, &Config::default());
    assert_eq!(a.devices.len(), 2);
    assert!(a.devices[1].randomized);
}
#[test]
fn rule_012_periodic_communication_and_jitter() {
    let mut rows: Vec<_> = (0..5).map(|t| packet(t * 5000)).collect();
    check(12, &rows, &Config::default());
    rows[1].ts += 500;
    assert!(!analyze(&rows, &Config::default())
        .alerts
        .iter()
        .any(|a| a.rule == "IOT-012"));
}
#[test]
fn rule_013_protocol_change() {
    let mut rows = prior(6);
    rows[5].proto = "udp".into();
    check(13, &rows, &Config::default());
}
#[test]
fn rule_014_connection_count_spike() {
    let mut rows = prior(5);
    rows.extend((0..15).map(|i| conn(300_000 + i)));
    check(14, &rows, &Config::default());
}
#[test]
fn rule_015_ratio_requires_two_observed_directions() {
    check(
        15,
        &[Event {
            bytes: 100_000,
            ..conn(0)
        }],
        &Config::default(),
    );
    assert!(!analyze(
        &[Event {
            bytes: 100_000,
            reply_bytes: None,
            ..conn(0)
        }],
        &Config::default()
    )
    .alerts
    .iter()
    .any(|a| a.rule == "IOT-015"));
}
#[test]
fn rule_016_behavior_change() {
    let mut rows = prior(6);
    rows[5].dst = "203.0.113.99".into();
    rows[5].proto = "udp".into();
    check(16, &rows, &Config::default());
}
#[test]
fn rule_017_dns_failures() {
    let rows: Vec<_> = (0..10)
        .map(|i| dns(i, if i < 6 { "NXDOMAIN" } else { "NOERROR" }))
        .collect();
    check(17, &rows, &Config::default());
    let a = analyze(&rows, &Config::default());
    assert_eq!(a.windows[0].nxdomain_ratio, Some(0.6));
    assert_eq!(a.windows[0].dns_query_count, Some(10));
    assert_eq!(a.windows[0].sent, 0);
    assert!(a.windows[0].packet_rate.is_none());
}
#[test]
fn rule_018_local_peers() {
    let mut rows = prior(5);
    rows.extend((1..4).map(|i| Event {
        dst: format!("192.168.1.{i}"),
        ..conn(300_000 + i)
    }));
    check(18, &rows, &Config::default());
}
#[test]
fn rule_019_packet_burst_and_custom_threshold() {
    let rows: Vec<_> = (0..1000).map(packet).collect();
    check(19, &rows, &Config::default());
    let mut c = Config::default();
    c.thresholds.insert("IOT-019".into(), 2.);
    check(19, &rows[..2], &c);
}
#[test]
fn rule_020_independent_signals() {
    let rows: Vec<_> = (1..31)
        .map(|i| Event {
            dst: format!("203.0.113.{i}"),
            dport: Some(23),
            state: Some("REJ".into()),
            ..conn(i)
        })
        .collect();
    check(20, &rows, &Config::default());
    let a = analyze(&rows, &Config::default());
    assert_eq!(
        a.alerts
            .iter()
            .map(|hit| &hit.group)
            .collect::<BTreeSet<_>>()
            .len(),
        1
    );
}
#[test]
fn default_rule_catalog_is_complete() {
    let all = rules();
    assert_eq!(all.len(), 20);
    for (n, r) in all.iter().enumerate() {
        assert_eq!(r.id, format!("IOT-{:03}", n + 1));
        assert!(r.enabled && r.cooldown > 0 && !r.description.is_empty() && !r.required.is_empty());
    }
}
#[test]
fn cooldown_merges_without_destroying_first_evidence() {
    let rows: Vec<_> = [0, 60_000, 900_000]
        .into_iter()
        .map(|ts| Event {
            dport: Some(23),
            ..packet(ts)
        })
        .collect();
    let a = analyze(&rows, &Config::default());
    let alerts: Vec<_> = a.alerts.iter().filter(|a| a.rule == "IOT-007").collect();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[1].count, 2);
    assert_eq!(alerts[1].last, 60_000);
    assert_eq!(alerts[1].event_index, 0);
}
#[test]
fn packet_window_moments_and_reverse_accounting() {
    let mut reply = packet(2000);
    std::mem::swap(&mut reply.src, &mut reply.dst);
    std::mem::swap(&mut reply.mac, &mut reply.dst_mac);
    reply.bytes = 300;
    let a = analyze(&[reply, packet(0)], &Config::default());
    assert_eq!(a.devices.len(), 1);
    assert_eq!(a.windows.len(), 5);
    for w in a.windows {
        assert_eq!((w.sent, w.received), (100, 300));
        assert_eq!(w.packet_size_std, Some(100.));
        assert_eq!(w.average_packet_size, Some(200.));
        assert_eq!(w.inter_arrival_time, Some(2.));
        assert_eq!(w.day_of_week, 3);
        assert_eq!(w.packet_rate, Some(2. / w.seconds as f64));
    }
}
#[test]
fn missing_encrypted_and_zero_are_distinct() {
    let a = analyze(
        &[Event {
            bytes_missing: true,
            dport: Some(853),
            reply_bytes: Some(0),
            packets: None,
            ..conn(0)
        }],
        &Config::default(),
    );
    let w = &a.windows[0];
    assert_eq!(w.download_rate, Some(0.));
    assert_eq!(w.upload_rate, None);
    assert_eq!(w.packet_rate, None);
    assert_eq!(w.missing["dns"], "Encrypted");
    assert_eq!(w.dns_query_count, None);
}
#[test]
fn risk_normalizes_available_sources_and_rejects_nonfinite_values() {
    let weights = Config::default().weights;
    let unavailable = analyze(
        &[packet(0)],
        &Config {
            weights: [0., 1., 0.],
            ..Default::default()
        },
    );
    assert_eq!(unavailable.devices[0].risk, None);
    assert_eq!(unavailable.alerts[0].risk, None);
    assert_eq!(unavailable.devices[0].completeness, 0.);
    let r = score([Some(80.), None, None], weights);
    assert_eq!(r.score, Some(80));
    assert!((r.completeness - 0.45).abs() < 1e-9);
    assert_eq!(
        score([Some(100.), Some(20.), Some(10.)], weights).score,
        Some(54)
    );
    assert_eq!(score([None, None, Some(f64::NAN)], weights).score, None);
    assert_eq!(score([Some(100.), None, None], [0.; 3]).score, None);
}
#[test]
fn observed_clean_minutes_decay_risk_but_one_idle_gap_does_not() {
    let short = analyze(&[packet(0), packet(3600000)], &Config::default());
    let long = analyze(&prior(10), &Config::default());
    assert!(long.devices[0].risk < short.devices[0].risk);
}
#[test]
fn ip_history_and_replay_determinism() {
    let rows = [
        packet(10),
        Event {
            src: "192.168.1.12".into(),
            ..packet(60_000)
        },
    ];
    let a = analyze(&rows, &Config::default());
    assert_eq!(a.devices.len(), 1);
    assert_eq!(a.devices[0].ips.len(), 2);
    assert_eq!(
        serde_json::to_value(a).unwrap(),
        serde_json::to_value(analyze(&rows, &Config::default())).unwrap()
    );
}
#[test]
fn malformed_mac_broadcast_and_extreme_timestamps_do_not_panic() {
    let rows = [
        Event {
            mac: Some("🏠invalid".into()),
            ..packet(i64::MIN)
        },
        Event {
            mac: Some("ff:ff:ff:ff:ff:ff".into()),
            ..packet(i64::MAX)
        },
    ];
    let a = analyze(&rows, &Config::default());
    assert_eq!(a.devices.len(), 2);
    assert!(a.devices.iter().all(|d| d.mac.is_none()));
}

#[test]
fn high_cardinality_retains_late_critical_group_and_original_counter_visibility() {
    let mut rows = vec![
        Event {
            src: "192.168.1.2".into(),
            mac: None,
            ..dns(0, "NOERROR")
        },
        Event {
            src: "192.168.1.3".into(),
            mac: None,
            bytes: 0,
            reply_bytes: None,
            ..conn(1)
        },
        Event {
            src: "192.168.1.4".into(),
            mac: None,
            bytes_missing: true,
            reply_bytes: Some(0),
            ..conn(2)
        },
    ];
    rows.extend((0..WINDOW_LIMIT).map(|i| Event {
        src: format!("10.0.{}.{}", i / 250, i % 250 + 1),
        mac: None,
        ..packet(i as i64 + 60_000)
    }));
    let late = rows.len();
    for ts in [110_000, 130_000] {
        rows.push(Event {
            dst: "203.0.113.123".into(),
            ..packet(ts)
        });
    }
    let a = analyze(
        &rows,
        &Config {
            indicators: vec![Indicator {
                value: "203.0.113.123".into(),
                confidence: 1.,
                source: "fixture".into(),
            }],
            ..Default::default()
        },
    );
    assert_eq!(a.devices.len(), WINDOW_LIMIT + 4);
    assert_eq!(a.windows.len(), WINDOW_LIMIT);
    assert!(a.windows.iter().all(|w| w.seconds == 60));
    assert_eq!(
        a.windows_omitted as usize + WINDOW_LIMIT,
        5 * a.devices.len() + 2
    );
    assert_eq!(a.alerts.len(), ALERT_LIMIT);
    assert_eq!(a.alerts_omitted as usize + ALERT_LIMIT, a.devices.len() + 1);
    let critical = a.alerts.iter().find(|a| a.rule == "IOT-010").unwrap();
    assert_eq!(critical.event_index, late);
    assert_eq!(
        (critical.count, critical.last, critical.risk),
        (2, 130_000, Some(100))
    );
    for (i, expected) in [(false, false), (true, false), (false, true)]
        .iter()
        .enumerate()
    {
        let d = &a.devices[i];
        assert!(!a.windows.iter().any(|w| w.device == d.id));
        assert_eq!((d.sent, d.received), (0, 0));
        assert_eq!((d.sent_observed, d.received_observed), *expected);
    }
}
