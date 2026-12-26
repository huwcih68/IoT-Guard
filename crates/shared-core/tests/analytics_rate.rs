//! Opt-in deterministic load test. All observations stay in memory.
use shared_core::{analyze, Config, Event};
use std::{hint::black_box, time::Instant};

const COUNT: usize = 25_000;
const RUNS: usize = 5;

fn fixture() -> Vec<Event> {
    (0..COUNT)
        .map(|i| {
            let device = (i / 2) % 32 + 1;
            let peer = (i / 64) % 8 + 1;
            let dns = peer == 1;
            let mut event = Event {
                ts: 1_735_689_600_000 + i as i64 * 20,
                kind: "packet".into(),
                src: format!("192.168.10.{device}"),
                dst: format!("203.0.113.{peer}"),
                sport: Some(50_000 + (i / 2 % 2048) as u16),
                dport: Some(if dns { 53 } else { 443 }),
                proto: if dns { "udp" } else { "tcp" }.into(),
                packets: Some(1),
                mac: Some(format!("00:01:02:03:04:{device:02x}")),
                bytes: 64 + (i % 1300) as u64,
                ..Default::default()
            };
            if dns {
                event.domain = Some(format!("node-{device}.test"));
                event.qtype = Some("A".into());
            }
            if i % 2 == 1 {
                std::mem::swap(&mut event.src, &mut event.dst);
                std::mem::swap(&mut event.sport, &mut event.dport);
                std::mem::swap(&mut event.mac, &mut event.dst_mac);
                if dns {
                    event.rcode = Some("NOERROR".into());
                }
            }
            event
        })
        .collect()
}

#[test]
#[ignore = "explicit debug-mode benchmark"]
fn measure_analytics() {
    let input = fixture();
    let cfg = Config::default();
    let mut samples = Vec::with_capacity(RUNS);
    for i in 0..=RUNS {
        let now = Instant::now();
        let result = black_box(analyze(black_box(&input), &cfg));
        let elapsed = now.elapsed().as_secs_f64();
        assert_eq!(result.devices.len(), 32);
        assert_eq!(result.event_devices.len(), COUNT);
        assert!(result.event_devices.iter().all(|owners| owners.len() == 1));
        assert_eq!(result.alerts_omitted + result.windows_omitted, 0);
        let measured: u64 = result.devices.iter().map(|d| d.received + d.sent).sum();
        assert_eq!(measured, input.iter().map(|e| e.bytes).sum::<u64>());
        println!(
            "trial={i} seconds={elapsed:.6} windows={} alerts={} events_per_second={:.1}",
            result.windows.len(),
            result.alerts.len(),
            COUNT as f64 / elapsed
        );
        if i > 0 {
            samples.push(elapsed);
        }
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "median_seconds={:.6} median_events_per_second={:.1}",
        samples[RUNS / 2],
        COUNT as f64 / samples[RUNS / 2]
    );
}
