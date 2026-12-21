use crate::{
    identity::{local, Observation},
    Event, Window,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const DURATIONS: [u64; 5] = [60, 10, 300, 3600, 86400];

#[derive(Default)]
pub(crate) struct Seen {
    destinations: HashSet<String>,
    domains: HashSet<String>,
    queries: HashSet<String>,
}

#[derive(Default)]
pub(crate) struct Bucket {
    pub window: Window,
    pub sent_observed: bool,
    pub received_observed: bool,
    pub destinations: BTreeSet<String>,
    pub domains: BTreeSet<String>,
    pub ports: BTreeSet<u16>,
    pub local_peers: BTreeSet<String>,
    pub connections: Option<u64>,
    pub hour: u8,
    pub conflict: Option<usize>,
    pub periodic: Option<(String, f64, u64, usize)>,
    pub burst: u64,
    pub burst_index: usize,
}

#[derive(Default)]
struct Dns {
    queries: u64,
    replies: u64,
    failures: u64,
    nx: u64,
    encrypted: bool,
    visible: bool,
    names: BTreeMap<String, Vec<i64>>,
}

impl Dns {
    fn insights(&self, window: &mut Window, seen: &mut Seen) {
        let mut new = 0;
        let mut regular = 0;
        for (name, times) in &self.names {
            if seen.queries.insert(name.clone()) {
                new += 1;
            }
            if times.len() >= 5 {
                let interval =
                    (times[times.len() - 1] - times[0]) as f64 / (times.len() - 1) as f64;
                if interval >= 1_000.0
                    && times
                        .windows(2)
                        .all(|t| ((t[1] - t[0]) as f64 - interval).abs() <= 0.05 * interval)
                {
                    regular += 1;
                }
            }
            if window.dns_pattern_examples.len() < 3
                && !name.ends_with(".arpa")
                && name.split('.').any(|label| {
                    !label.starts_with("xn--")
                        && label.len() >= 32
                        && label.bytes().filter(u8::is_ascii_digit).count() >= 12
                })
            {
                window.dns_pattern_examples.push(name.clone());
            }
        }
        if new > 0 {
            window.dns_signals.push(format!(
                "{new} first-seen query name{}",
                if new == 1 { "" } else { "s" }
            ));
        }
        if self.names.len() >= 20 && self.names.len() as f64 >= 0.8 * self.queries as f64 {
            window.dns_signals.push(format!(
                "High diversity. {} names in {} queries",
                self.names.len(),
                self.queries
            ));
        }
        if self.replies >= 10 && self.nx * 2 >= self.replies {
            window.dns_signals.push(format!(
                "High NXDOMAIN ratio. {} of {} replies",
                self.nx, self.replies
            ));
        }
        if regular > 0 {
            window.dns_signals.push(format!(
                "{regular} periodically queried name{}",
                if regular == 1 { "" } else { "s" }
            ));
        }
        if !window.dns_pattern_examples.is_empty() {
            window
                .dns_signals
                .push("Long DNS labels with many digits".into());
        }
    }
}

fn increment(value: &mut Option<u64>, add: Option<u64>) {
    *value = value.zip(add).map(|(a, b)| a.saturating_add(b));
}

fn ratio(value: u64, total: u64) -> Option<f64> {
    (total > 0).then(|| value as f64 / total as f64)
}

pub(crate) fn start_of(ts: i64, seconds: u64) -> i64 {
    let ms = seconds as i64 * 1000;
    ts.saturating_sub(ts.rem_euclid(ms))
}

/// Disjoint event-time buckets. A Zeek summary belongs to the bucket of its start.
pub(crate) fn aggregate(
    id: &str,
    seconds: u64,
    events: &[Event],
    rows: &[Observation],
    seen: &mut Seen,
) -> Bucket {
    let start = start_of(events[rows[0].index].ts, seconds);
    let hour = (start.rem_euclid(86_400_000) / 3_600_000) as u8;
    let angle = hour as f64 * std::f64::consts::TAU / 24.0;
    let mut w = Window {
        device: id.into(),
        start,
        seconds,
        packets_sent: Some(0),
        packets_received: Some(0),
        udp_packets: Some(0),
        icmp_packets: Some(0),
        day_of_week: (start.div_euclid(86_400_000) + 3).rem_euclid(7) as u8,
        hour_sin: angle.sin(),
        hour_cos: angle.cos(),
        ..Window::default()
    };
    let mut b = Bucket {
        hour,
        ..Bucket::default()
    };
    let mut dns = Dns::default();
    let mut byte_missing = [false; 2];
    let (mut n, mut mean, mut m2) = (0_u64, 0.0, 0.0);
    let mut flows = HashSet::new();
    let mut seen_traffic = false;
    let mut conn_record = false;
    let mut duration_total = 0.0;
    let mut duration_count = 0;
    let mut intervals = HashMap::<_, Vec<(i64, usize)>>::new();
    let mut burst_counters = HashMap::<i64, u64>::new();
    let mut first = None;
    let mut last = 0;
    let mut arrivals = 0;
    for obs in rows {
        let e = &events[obs.index];
        let packet = e.kind == "packet";
        let conn = e.kind == "conn";
        let dns_row = e.kind == "dns";
        let dns_packet = packet
            && (e.qtype.is_some()
                || e.rcode.is_some()
                || (e.domain.is_some() && (e.sport == Some(53) || e.dport == Some(53))));
        let reply = dns_packet && (e.sport == Some(53) || e.rcode.is_some());
        let request = obs.outgoing && (dns_row || (dns_packet && !reply));
        let response = (dns_row && obs.outgoing) || (reply && !obs.outgoing);
        if obs.conflict {
            b.conflict.get_or_insert(obs.index);
        }
        if request || response {
            dns.visible = true;
            if request {
                dns.queries += 1;
                if seconds == 60 {
                    if let Some(name) = e.domain.as_deref().filter(|s| !s.is_empty() && *s != "-") {
                        dns.names
                            .entry(name.trim_end_matches('.').to_ascii_lowercase())
                            .or_default()
                            .push(e.ts);
                    }
                }
            }
            if let Some(code) = e
                .rcode
                .as_deref()
                .filter(|s| response && !s.is_empty() && *s != "-")
            {
                dns.replies += 1;
                if !code.eq_ignore_ascii_case("NOERROR") && code != "0" {
                    dns.failures += 1;
                    if code.eq_ignore_ascii_case("NXDOMAIN") || code == "3" {
                        dns.nx += 1;
                    }
                }
            }
        }
        dns.encrypted |= matches!(e.dport, Some(853)) || matches!(e.sport, Some(853));
        if obs.outgoing || response {
            if let Some(domain) = e.domain.as_deref().filter(|s| !s.is_empty() && *s != "-") {
                b.domains
                    .insert(domain.trim_end_matches('.').to_ascii_lowercase());
            }
        }
        if obs.outgoing && !e.dst.is_empty() && e.src != e.dst {
            b.destinations.insert(e.dst.clone());
            if local(&e.dst) {
                b.local_peers.insert(e.dst.clone());
            }
            if let Some(p) = e.dport {
                b.ports.insert(p);
            }
            if seconds == 60 && (packet || conn || dns_row) && !reply {
                intervals
                    .entry((&e.dst, e.dport, &e.proto))
                    .or_default()
                    .push((e.ts, obs.index));
            }
        }
        // Metadata-only Zeek records never contribute duplicate traffic bytes.
        if !packet && !conn {
            continue;
        }
        seen_traffic = true;
        if !e.proto.is_empty() {
            *w.protocol_distribution.entry(e.proto.clone()).or_default() += 1;
        }
        let original = (!e.bytes_missing).then_some(e.bytes);
        let reverse = if packet { Some(0) } else { e.reply_bytes };
        let op = if packet { Some(1) } else { e.packets };
        let rp = if packet { Some(0) } else { e.reply_packets };
        let (up, down, pu, pd) = if obs.outgoing {
            (original, reverse, op, rp)
        } else {
            (reverse, original, rp, op)
        };
        byte_missing[0] |= up.is_none();
        byte_missing[1] |= down.is_none();
        b.sent_observed |= up.is_some();
        b.received_observed |= down.is_some();
        w.sent = w.sent.saturating_add(up.unwrap_or_default());
        w.received = w.received.saturating_add(down.unwrap_or_default());
        increment(&mut w.packets_sent, pu);
        increment(&mut w.packets_received, pd);
        let count = pu.zip(pd).map(|(u, d)| u.saturating_add(d));
        match e.proto.as_str() {
            "udp" => increment(&mut w.udp_packets, count),
            "icmp" | "icmpv6" => increment(&mut w.icmp_packets, count),
            _ => {}
        }
        if packet {
            first.get_or_insert(e.ts);
            last = e.ts;
            arrivals += 1;
            if let Some(size) = original {
                n += 1;
                let delta = size as f64 - mean;
                mean += delta / n as f64;
                m2 += delta * (size as f64 - mean);
            }
            let counter = burst_counters.entry(start_of(e.ts, 10)).or_default();
            *counter += 1;
            if *counter > b.burst {
                b.burst = *counter;
                b.burst_index = obs.index;
            }
        }
        if conn {
            conn_record = true;
            if let Some(duration) = e.duration.filter(|d| d.is_finite() && *d >= 0.0) {
                duration_total += duration;
                duration_count += 1;
            }
            if let Some(state) = e.state.as_deref().filter(|s| !s.is_empty() && *s != "-") {
                let failures = w.failed_connections.get_or_insert(0);
                *failures += u64::from(matches!(
                    state,
                    "S0" | "REJ" | "RSTOS0" | "RSTRH" | "SH" | "SHR" | "failed"
                ));
            }
        }
        if obs.outgoing
            && (e.proto == "tcp" || e.proto == "udp")
            && (conn
                || (e.sport.is_some()
                    && e.dport.is_some()
                    && flows.insert((&e.dst, e.sport, e.dport, &e.proto))))
        {
            *b.connections.get_or_insert(0) += 1;
            if e.proto == "tcp" {
                *w.tcp_connections.get_or_insert(0) += 1;
            }
        }
    }
    for ((peer, port, proto), times) in intervals {
        if times.len() < 4 {
            continue;
        }
        let mean = (times.last().unwrap().0 - times[0].0) as f64 / (times.len() - 1) as f64;
        if mean >= 1000.0
            && times
                .windows(2)
                .all(|t| ((t[1].0 - t[0].0) as f64 - mean).abs() <= mean * 0.05)
            && b.periodic
                .as_ref()
                .is_none_or(|(_, _, n, idx)| (times.len() as u64, times[0].1) > (*n, *idx))
        {
            let endpoint = format!(
                "{peer} / {proto} {}",
                port.map_or_else(|| "-".into(), |p| p.to_string())
            );
            b.periodic = Some((endpoint, mean / 1000.0, times.len() as u64, times[0].1));
        }
    }
    w.unique_destination_ips = b.destinations.len() as u64;
    w.unique_destination_ports = b.ports.len() as u64;
    w.new_destination_count = b
        .destinations
        .iter()
        .filter(|v| seen.destinations.insert((*v).clone()))
        .count() as u64;
    if dns.visible || !b.domains.is_empty() {
        w.unique_domains = Some(b.domains.len() as u64);
        w.new_domain_count = Some(
            b.domains
                .iter()
                .filter(|v| seen.domains.insert((*v).clone()))
                .count() as u64,
        );
    } else {
        w.missing.insert(
            "domains".into(),
            if dns.encrypted {
                "Encrypted"
            } else {
                "NotObserved"
            }
            .into(),
        );
    }
    w.dns_responses = dns.replies;
    w.dns_query_count = dns.visible.then_some(dns.queries);
    w.dns_failure_ratio = ratio(dns.failures, dns.replies);
    w.nxdomain_ratio = ratio(dns.nx, dns.replies);
    if seconds == 60 && dns.visible {
        dns.insights(&mut w, seen);
    }
    if !dns.visible {
        w.missing.insert(
            "dns".into(),
            if dns.encrypted {
                "Encrypted"
            } else {
                "NotObserved"
            }
            .into(),
        );
    }
    if !seen_traffic {
        w.packets_sent = None;
        w.packets_received = None;
        w.udp_packets = None;
        w.icmp_packets = None;
        w.missing.insert("traffic".into(), "Unsupported".into());
    } else {
        if byte_missing[0] {
            w.missing.insert("sent".into(), "NotObserved".into());
        }
        if byte_missing[1] {
            w.missing.insert("received".into(), "NotObserved".into());
        }
        w.upload_rate = (!byte_missing[0]).then(|| w.sent as f64 / seconds as f64);
        w.download_rate = (!byte_missing[1]).then(|| w.received as f64 / seconds as f64);
        let total = w
            .packets_sent
            .zip(w.packets_received)
            .map(|(u, d)| u.saturating_add(d));
        w.packet_rate = total.and_then(|p| ratio(p, seconds));
        if !byte_missing.contains(&true) {
            w.upload_download_ratio = ratio(w.sent, w.received);
            w.average_packet_size = total.and_then(|p| ratio(w.sent.saturating_add(w.received), p));
        }
        if w.packet_rate.is_none() {
            w.missing
                .insert("packet_counts".into(), "NotObserved".into());
        }
    }
    if n > 0 && !conn_record && !byte_missing.contains(&true) {
        w.packet_size_std = Some((m2 / n as f64).sqrt());
    }
    if arrivals > 1 && !conn_record {
        w.inter_arrival_time =
            first.map(|ts| last.saturating_sub(ts) as f64 / (arrivals - 1) as f64 / 1000.0);
    }
    if duration_count > 0 && duration_total.is_finite() {
        w.connection_duration = Some(duration_total / duration_count as f64);
    }
    if conn_record || !seen_traffic {
        w.missing
            .insert("packet_timing_and_spread".into(), "Unsupported".into());
    }
    if !conn_record {
        w.missing
            .insert("connection_state_and_duration".into(), "Unsupported".into());
    }
    b.window = w;
    b
}
