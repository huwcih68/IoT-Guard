//! Passive, session-scoped network analytics. Callers own persistence and capture.
#![forbid(unsafe_code)]

mod baseline;
mod detection;
mod features;
mod identity;
mod model;
mod retention;
mod risk;
mod rules;
pub use features::DURATIONS;
pub use model::*;
pub use risk::score;
pub use rules::{configured_rules, rules};

use baseline::History;
use detection::{Detector, Findings};
use features::{aggregate, start_of, Seen};
use identity::{Inventory, Observation};
use retention::Retention;
use std::collections::HashSet;

pub const WINDOW_LIMIT: usize = 20_000;
pub const ALERT_LIMIT: usize = 4_000;

#[derive(Default)]
struct State {
    history: History,
    last_alert: [Option<Alert>; 20],
    clean_run: u64,
    visited: bool,
}

impl State {
    fn apply(&mut self, d: &mut Device, f: &Findings, weights: [f64; 3]) {
        let current = score([f.rule_points, None, f.intelligence], weights);
        if f.rule_points == Some(0.) && f.intelligence.is_none() {
            // Decay on observed clean minutes only. Idle periods supply no evidence.
            self.clean_run += 1;
            if self.clean_run >= 5 && d.risk.is_some_and(|p| p > 0) {
                let previous = &d.risk_detail;
                d.risk_detail = score(
                    [
                        previous.rule.map(|v| v * 0.90),
                        None,
                        previous.intelligence.map(|v| v * 0.90),
                    ],
                    weights,
                );
            }
        } else {
            self.clean_run = 0;
        }
        if current.score >= d.risk_detail.score {
            d.risk_detail = current;
        }
        d.risk = d.risk_detail.score;
        d.completeness = d.risk_detail.completeness;
    }

    fn emit(
        &mut self,
        d: &Device,
        f: Findings,
        ctx: &Context,
        retained: &mut Retention,
        rows: &[Observation],
    ) {
        let start = start_of(ctx.events[rows[0].index].ts, 60);
        for hit in f.hits {
            let rule = &ctx.detector.rules[hit.number - 1];
            let e = &ctx.events[hit.index];
            let ts = e.ts;
            let slot = &mut self.last_alert[hit.number - 1];
            if let Some(alert) = slot.as_mut() {
                if ts.saturating_sub(alert.ts) < rule.cooldown as i64 * 1000 {
                    alert.last = ts;
                    alert.count += hit.count;
                    alert.risk = alert.risk.max(d.risk);
                    continue;
                }
            }
            if let Some(previous) = slot.take() {
                retained.alert(previous);
            }
            let ip = if rows.iter().any(|r| r.index == hit.index && r.outgoing) {
                &e.src
            } else {
                &e.dst
            };
            let group = format!("{}-{start}", d.id);
            *slot = Some(Alert {
                id: format!("{group}-{}", rule.id),
                group,
                ts,
                last: ts,
                device: d.id.clone(),
                ip: ip.clone(),
                rule: rule.id.clone(),
                name: rule.name.clone(),
                severity: rule.severity.clone(),
                confidence: hit.confidence,
                evidence: hit.evidence,
                action: rule.action.clone(),
                risk: d.risk,
                count: hit.count,
                event_index: hit.index,
            });
        }
    }
}

struct Context<'a> {
    detector: Detector<'a>,
    events: &'a [Event],
    trusted: HashSet<&'a str>,
    weights: [f64; 3],
}

/// Scope every invocation to a single session and data source. Timestamps are UTC milliseconds.
/// Event indices always refer to the original slice, including for out-of-order logs.
pub fn analyze(events: &[Event], config: &Config) -> Analysis {
    let rules = configured_rules(config);
    let ctx = Context {
        detector: Detector::new(&rules, &config.indicators),
        events,
        trusted: config.trusted.iter().map(String::as_str).collect(),
        weights: config.weights,
    };
    let mut inventory = Inventory::default();
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by_key(|&i| events[i].ts);
    let mut out = Analysis {
        event_devices: vec![vec![]; events.len()],
        ..Default::default()
    };
    for i in order {
        out.event_devices[i] = inventory.observe(&events[i], i);
    }
    inventory.stabilize_ids(events, &mut out.event_devices);
    let mut retained = Retention::default();
    for track in inventory.tracks {
        let mut d = track.device;
        let mut state = State::default();
        for seconds in DURATIONS {
            let mut seen = Seen::default();
            let mut pending = track.observations.as_slice();
            while let Some(first) = pending.first() {
                let start = start_of(events[first.index].ts, seconds);
                let len =
                    pending.partition_point(|obs| start_of(events[obs.index].ts, seconds) == start);
                let (rows, rest) = pending.split_at(len);
                pending = rest;
                if seconds != 60 && retained.skip_optional() {
                    continue;
                }
                let bucket = aggregate(&d.id, seconds, events, rows, &mut seen);
                // Evaluate each signal once on the canonical one-minute timeline.
                if seconds != 60 {
                    retained.window(bucket.window, false, None);
                    continue;
                }
                d.sent = d.sent.saturating_add(bucket.window.sent);
                d.received = d.received.saturating_add(bucket.window.received);
                d.sent_observed |= bucket.sent_observed;
                d.received_observed |= bucket.received_observed;
                let stale = state.history.stale(start);
                if stale {
                    state.history = History::default();
                }
                let unknown = !state.visited && !ctx.trusted.contains(d.id.as_str());
                let findings = ctx
                    .detector
                    .inspect(&bucket, &state.history, rows, events, unknown);
                state.visited = true;
                state.apply(&mut d, &findings, ctx.weights);
                let learn = !findings.severe;
                let anomalous = findings.anomalous;
                retained.window(bucket.window.clone(), !findings.hits.is_empty(), d.risk);
                state.emit(&d, findings, &ctx, &mut retained, rows);
                if learn {
                    state.history.learn(bucket);
                }
                d.baseline = if anomalous {
                    "Anomaly Detected"
                } else if stale {
                    "Baseline Stale"
                } else if state.history.ready() {
                    "Baseline Ready"
                } else if state.history.len() < 2 {
                    "Insufficient Data"
                } else {
                    "Learning"
                }
                .into();
            }
        }
        for alert in state.last_alert.into_iter().flatten() {
            retained.alert(alert);
        }
        d.profile = state.history.profile();
        out.devices.push(d);
    }
    retained.finish(&mut out);
    out
}
