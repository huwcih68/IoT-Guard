use crate::{features::Bucket, Profile, Stats};
use std::collections::{BTreeMap, VecDeque};

pub(crate) const MIN_SAMPLES: usize = 5;
const MAX_SAMPLES: usize = 120;
const STALE: i64 = 86_400_000;

#[derive(Default)]
pub(crate) struct History {
    rows: VecDeque<Bucket>,
    pub destinations: BTreeMap<String, u64>,
    pub ports: BTreeMap<u16, u64>,
    pub protocols: BTreeMap<String, u64>,
    pub hours: BTreeMap<u8, u64>,
    domains: BTreeMap<String, u64>,
}

fn median(sorted: &[f64]) -> f64 {
    (sorted[sorted.len() / 2] + sorted[(sorted.len() - 1) / 2]) / 2.0
}

fn stats(mut values: Vec<f64>) -> Stats {
    if values.is_empty() {
        return Stats::default();
    }
    let ewma = values
        .iter()
        .copied()
        .reduce(|mean, x| mean * 0.8 + 0.2 * x);
    values.sort_by(f64::total_cmp);
    let middle = median(&values);
    let p95 = values[(values.len() * 95).div_ceil(100) - 1];
    for x in &mut values {
        *x = (*x - middle).abs();
    }
    values.sort_by(f64::total_cmp);
    Stats {
        median: Some(middle),
        p95: Some(p95),
        mad: Some(median(&values)),
        ewma,
    }
}

fn average(values: &[f64]) -> Option<f64> {
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

fn top<T: Ord + Clone>(counts: &BTreeMap<T, u64>) -> Vec<T> {
    let mut rows: Vec<_> = counts.iter().collect();
    rows.sort_by_key(|(_, count)| std::cmp::Reverse(**count));
    rows.into_iter()
        .take(16)
        .map(|(key, _)| key.clone())
        .collect()
}

fn count<T: Ord + Clone>(counts: &mut BTreeMap<T, u64>, key: &T, amount: u64, add: bool) {
    if add {
        *counts.entry(key.clone()).or_default() += amount;
    } else if let Some(n) = counts.get_mut(key) {
        *n = n.saturating_sub(amount);
        if *n == 0 {
            counts.remove(key);
        }
    }
}

impl History {
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn ready(&self) -> bool {
        self.len() >= MIN_SAMPLES
    }
    pub fn stale(&self, current: i64) -> bool {
        self.rows
            .back()
            .is_some_and(|b| current.saturating_sub(b.window.start) >= STALE)
    }
    fn tally(&mut self, b: &Bucket, add: bool) {
        for item in &b.destinations {
            count(&mut self.destinations, item, 1, add);
        }
        for item in &b.domains {
            count(&mut self.domains, item, 1, add);
        }
        for item in &b.ports {
            count(&mut self.ports, item, 1, add);
        }
        for (item, n) in &b.window.protocol_distribution {
            count(&mut self.protocols, item, *n, add);
        }
        count(&mut self.hours, &b.hour, 1, add);
    }
    pub fn learn(&mut self, b: Bucket) {
        if self.rows.len() >= MAX_SAMPLES {
            if let Some(old) = self.rows.pop_front() {
                self.tally(&old, false);
            }
        }
        self.tally(&b, true);
        self.rows.push_back(b);
    }
    fn collect(&self, get: impl Fn(&Bucket) -> Option<f64>) -> Vec<f64> {
        self.rows.iter().filter_map(get).collect()
    }
    /// Exclude incomplete minutes from numeric comparisons.
    pub fn limit(
        &self,
        get: impl Fn(&Bucket) -> Option<f64>,
        multiplier: f64,
        floor: f64,
    ) -> Option<f64> {
        let values = self.collect(get);
        if values.len() < MIN_SAMPLES {
            return None;
        }
        let stat = stats(values);
        let center = stat.median?;
        Some(
            floor
                .max(center * multiplier)
                .max(center + 6.0 * stat.mad?)
                .max(stat.p95?),
        )
    }
    pub fn profile(&self) -> Profile {
        let up = self.collect(sent);
        let down = self.collect(received);
        let total = self.protocols.values().sum::<u64>() as f64;
        Profile {
            samples: self.len() as u64,
            avg_sent: average(&up),
            avg_received: average(&down),
            avg_packet_rate: average(&self.collect(|b| b.window.packet_rate)),
            avg_connections: average(&self.collect(connections)),
            domains: top(&self.domains),
            destinations: top(&self.destinations),
            ports: top(&self.ports),
            protocols: top(&self.protocols),
            hours: self.hours.keys().copied().collect(),
            protocol_distribution: self
                .protocols
                .iter()
                .map(|(p, n)| (p.clone(), *n as f64 / total))
                .collect(),
            sent: stats(up),
            received: stats(down),
        }
    }
}

pub(crate) fn sent(b: &Bucket) -> Option<f64> {
    b.window.upload_rate.map(|_| b.window.sent as f64)
}
pub(crate) fn received(b: &Bucket) -> Option<f64> {
    b.window.download_rate.map(|_| b.window.received as f64)
}
pub(crate) fn connections(b: &Bucket) -> Option<f64> {
    b.connections.map(|n| n as f64)
}
