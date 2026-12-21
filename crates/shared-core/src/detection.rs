use crate::{
    baseline::{connections, received, sent, History},
    features::Bucket,
    identity::Observation,
    Event, Indicator, Rule,
};
use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct Findings {
    pub hits: Vec<Hit>,
    pub intelligence: Option<f64>,
    pub anomalous: bool,
    pub severe: bool,
    pub rule_points: Option<f64>,
}

pub(crate) struct Hit {
    pub number: usize,
    pub evidence: String,
    pub index: usize,
    pub confidence: f64,
    pub count: u64,
}

pub(crate) struct Detector<'a> {
    pub rules: &'a [Rule],
    indicators: HashMap<String, &'a Indicator>,
}

fn key(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl<'a> Detector<'a> {
    pub fn new(rules: &'a [Rule], indicators: &'a [Indicator]) -> Self {
        let mut index = HashMap::<String, &Indicator>::new();
        for i in indicators {
            let normalized = key(&i.value);
            if !normalized.is_empty()
                && (0.0..=1.0).contains(&i.confidence)
                && index
                    .get(&normalized)
                    .is_none_or(|old| old.confidence < i.confidence)
            {
                index.insert(normalized, i);
            }
        }
        Self {
            rules,
            indicators: index,
        }
    }

    fn lookup(&self, e: &Event) -> Option<&Indicator> {
        [&e.src, &e.dst]
            .into_iter()
            .chain(&e.domain)
            .chain(&e.hash)
            .chain(&e.answers)
            .filter_map(|s| self.indicators.get(&key(s)).copied())
            .max_by(|a, b| a.confidence.total_cmp(&b.confidence))
    }

    pub fn inspect(
        &self,
        b: &Bucket,
        h: &History,
        rows: &[Observation],
        events: &[Event],
        unknown: bool,
    ) -> Findings {
        let w = &b.window;
        let mut f = Findings::default();
        let threshold = |n: usize| self.rules[n - 1].threshold;
        let enabled = |n: usize| self.rules[n - 1].enabled;
        let record = |f: &mut Findings, number: usize, value: f64, info: String, index: usize| {
            if enabled(number) && value >= threshold(number) {
                f.hits.push(Hit {
                    number,
                    evidence: info,
                    index,
                    confidence: self.rules[number - 1].confidence,
                    count: 1,
                });
            }
        };
        let last = rows[rows.len() - 1].index;
        if unknown {
            record(
                &mut f,
                1,
                1.,
                format!("Untrusted session identity {}", w.device),
                rows[0].index,
            );
        }
        if let Some(n) = w.dns_query_count {
            let index = rows
                .iter()
                .rev()
                .find(|r| {
                    r.outgoing && (events[r.index].qtype.is_some() || events[r.index].kind == "dns")
                })
                .map_or(last, |r| r.index);
            record(
                &mut f,
                5,
                n as f64,
                format!("{n} DNS queries in 60 s"),
                index,
            );
        }
        record(
            &mut f,
            6,
            w.unique_destination_ips as f64,
            format!("{} distinct peers in 60 s", w.unique_destination_ips),
            last,
        );
        let ports: Vec<_> = b
            .ports
            .iter()
            .filter(|&&p| {
                matches!(p, 21 | 23 | 69 | 513 | 514)
                    || (h.ready() && !h.ports.is_empty() && !h.ports.contains_key(&p) && p < 49152)
            })
            .copied()
            .collect();
        if !ports.is_empty() {
            let index = rows
                .iter()
                .find(|r| r.outgoing && events[r.index].dport == ports.first().copied())
                .map_or(last, |r| r.index);
            record(
                &mut f,
                7,
                ports.len() as f64,
                format!(
                    "Unexpected service ports {:?}",
                    &ports[..ports.len().min(8)]
                ),
                index,
            );
        }
        if let Some(n) = w.failed_connections {
            let index = rows
                .iter()
                .rev()
                .find(|r| {
                    matches!(
                        events[r.index].state.as_deref(),
                        Some("S0" | "REJ" | "RSTOS0" | "RSTRH" | "SH" | "SHR" | "failed")
                    )
                })
                .map_or(last, |r| r.index);
            record(
                &mut f,
                9,
                n as f64,
                format!("{n} failed connection summaries in 60 s"),
                index,
            );
        }
        if enabled(10) && !self.indicators.is_empty() {
            let mut matches = 0;
            let mut best = None::<(usize, &Indicator)>;
            for row in rows {
                if let Some(indicator) = self
                    .lookup(&events[row.index])
                    .filter(|i| i.confidence >= threshold(10))
                {
                    matches += 1;
                    if best.is_none_or(|(_, old)| old.confidence < indicator.confidence) {
                        best = Some((row.index, indicator));
                    }
                }
            }
            if let Some((index, i)) = best {
                f.intelligence = Some(i.confidence * 100.);
                f.hits.push(Hit { number: 10, confidence: i.confidence, index, count: matches,
                    evidence: format!("{matches} matching observations. Strongest IOC {} from {} ({:.0}% source confidence)",i.value,i.source,i.confidence*100.) });
            }
        }
        if let Some(index) = b.conflict {
            record(
                &mut f,
                11,
                1.,
                "Different unicast MAC observed for the same IP within 600 s".into(),
                index,
            );
        }
        if let Some((peer, interval, n, index)) = &b.periodic {
            record(
                &mut f,
                12,
                *n as f64,
                format!("{n} records to {peer} at {interval:.2} s intervals (±5%)"),
                *index,
            );
        }
        if let Some(ratio) = w.upload_download_ratio.filter(|_| w.sent >= 65536) {
            record(
                &mut f,
                15,
                ratio,
                format!("{} B sent / {} B received = {ratio:.2}", w.sent, w.received),
                last,
            );
        }
        if let Some(failures) = w.dns_failure_ratio.filter(|_| w.dns_responses >= 10) {
            let index = rows
                .iter()
                .rev()
                .find(|r| {
                    events[r.index]
                        .rcode
                        .as_deref()
                        .is_some_and(|s| !matches!(s, "NOERROR" | "0"))
                })
                .map_or(last, |r| r.index);
            record(
                &mut f,
                17,
                failures,
                format!(
                    "{:.1}% of {} DNS responses failed, {:.1}% NXDOMAIN",
                    failures * 100.,
                    w.dns_responses,
                    w.nxdomain_ratio.unwrap_or_default() * 100.
                ),
                index,
            );
        }
        record(
            &mut f,
            19,
            b.burst as f64,
            format!("{} packets in 10 s", b.burst),
            b.burst_index,
        );
        if h.ready() {
            let mut changes = Vec::new();
            for (n, label, current, limit) in [
                (
                    2,
                    "sent bytes",
                    sent(b),
                    h.limit(sent, threshold(2), 65536.),
                ),
                (
                    3,
                    "received bytes",
                    received(b),
                    h.limit(received, threshold(3), 65536.),
                ),
                (
                    14,
                    "connections",
                    connections(b),
                    h.limit(connections, threshold(14), 10.),
                ),
            ] {
                if let Some((value, upper)) =
                    current.zip(limit).filter(|(value, upper)| value > upper)
                {
                    record(
                        &mut f,
                        n,
                        threshold(n),
                        format!("{value:.0} {label} in 60 s, robust upper limit {upper:.0}"),
                        last,
                    );
                    changes.push(label);
                }
            }
            let mut peers = b
                .destinations
                .iter()
                .filter(|ip| !h.destinations.contains_key(*ip));
            if let Some(peer) = peers.next() {
                let n = peers.count() + 1;
                let index = rows
                    .iter()
                    .find(|r| r.outgoing && &events[r.index].dst == peer)
                    .map_or(last, |r| r.index);
                record(
                    &mut f,
                    4,
                    n as f64,
                    format!("{n} unfamiliar peer(s), including {peer}"),
                    index,
                );
                changes.push("destinations");
            }
            if !h.hours.contains_key(&b.hour) {
                record(
                    &mut f,
                    8,
                    h.len() as f64,
                    format!("UTC hour {} absent from {} clean minutes", b.hour, h.len()),
                    last,
                );
            }
            let protocols: Vec<_> = w
                .protocol_distribution
                .keys()
                .filter(|p| !h.protocols.contains_key(*p))
                .collect();
            if !h.protocols.is_empty() && !protocols.is_empty() {
                record(
                    &mut f,
                    13,
                    protocols.len() as f64,
                    format!(
                        "New transport protocols {:?}",
                        &protocols[..protocols.len().min(8)]
                    ),
                    last,
                );
                changes.push("protocols");
            }
            if !h.ports.is_empty() && b.ports.iter().any(|p| !h.ports.contains_key(p)) {
                changes.push("ports");
            }
            record(
                &mut f,
                16,
                changes.len() as f64,
                format!("Behavior changed across {}", changes.join(", ")),
                last,
            );
            let n = b
                .local_peers
                .iter()
                .filter(|p| !h.destinations.contains_key(*p))
                .count();
            record(
                &mut f,
                18,
                n as f64,
                format!("{n} new private peers in 60 s"),
                last,
            );
        }
        // Derived signals and an unknown identity are not independent corroboration.
        let related: Vec<_> = f
            .hits
            .iter()
            .filter(|hit| !matches!(hit.number, 1 | 16))
            .map(|hit| self.rules[hit.number - 1].id.as_str())
            .collect();
        record(
            &mut f,
            20,
            related.len() as f64,
            format!("Concurrent signals {}", related.join(", ")),
            last,
        );
        for hit in &f.hits {
            let severity = self.rules[hit.number - 1].severity.as_str();
            f.severe |= matches!(severity, "High" | "Critical");
            f.anomalous |= matches!(severity, "Medium" | "High" | "Critical");
            // IOC confidence is already its own risk input.
            if hit.number == 10 {
                continue;
            }
            let points = match severity {
                "Critical" => 100.,
                "High" => 80.,
                "Medium" => 50.,
                _ => 25.,
            };
            f.rule_points = Some(
                f.rule_points
                    .unwrap_or_default()
                    .max(points * hit.confidence),
            );
        }
        if f.hits.is_empty()
            && w.packet_rate.is_some()
            && w.upload_rate.is_some()
            && w.download_rate.is_some()
            && self.rules.iter().any(|r| {
                r.enabled && matches!(r.id.as_str(), "IOT-006" | "IOT-007" | "IOT-015" | "IOT-019")
            })
        {
            f.rule_points = Some(0.);
        }
        f
    }
}
