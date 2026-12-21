//! Bound the output of a session independently of analysis and cooldown state.
use crate::{Alert, Analysis, Window, ALERT_LIMIT, WINDOW_LIMIT};
use std::collections::BTreeMap;

// Last key wins. IDs make ties deterministic, even with equal timestamps.
type AlertRank = (Option<u8>, u8, i64, String);
type WindowRank = (bool, bool, Option<u8>, i64, u64, String);

#[derive(Default)]
pub(crate) struct Retention {
    alerts: BTreeMap<AlertRank, Alert>,
    windows: BTreeMap<WindowRank, Window>,
    omitted_alerts: u64,
    omitted_windows: u64,
}

impl Retention {
    /// Insert only finalized cooldown groups so omitted counts are groups, not hits.
    pub fn alert(&mut self, alert: Alert) {
        let severity = match alert.severity.as_str() {
            "Critical" => 4,
            "High" => 3,
            "Medium" => 2,
            _ => 1,
        };
        let key = (alert.risk, severity, alert.last, alert.id.clone());
        self.alerts.insert(key, alert);
        if self.alerts.len() > ALERT_LIMIT {
            self.alerts.pop_first();
            self.omitted_alerts += 1;
        }
    }

    /// Once full, skip calculations for optional resolutions. Canonical minutes
    /// can still displace any of these and always run through the detector.
    pub fn skip_optional(&mut self) -> bool {
        let full = self.windows.len() >= WINDOW_LIMIT;
        self.omitted_windows += u64::from(full);
        full
    }

    pub fn window(&mut self, w: Window, signal: bool, risk: Option<u8>) {
        let key = (
            w.seconds == 60,
            signal,
            risk,
            w.start,
            w.seconds,
            w.device.clone(),
        );
        self.windows.insert(key, w);
        if self.windows.len() > WINDOW_LIMIT {
            self.windows.pop_first();
            self.omitted_windows += 1;
        }
    }

    pub fn finish(self, out: &mut Analysis) {
        out.alerts_omitted = self.omitted_alerts;
        out.windows_omitted = self.omitted_windows;
        out.alerts = self.alerts.into_values().collect();
        out.windows = self.windows.into_values().collect();
        out.alerts.sort_by_key(|a| std::cmp::Reverse(a.ts));
        out.windows.sort_by_key(|w| (w.start, w.seconds));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_risk_uses_severity_then_recency_and_id_regardless_of_arrival_order() {
        let mut retained = Retention::default();
        for i in (0..ALERT_LIMIT + 1).rev() {
            retained.alert(Alert {
                id: format!("{i:05}"),
                severity: "Low".into(),
                risk: Some(35),
                last: 20,
                ..Default::default()
            });
        }
        for (id, severity, last, risk) in [
            ("critical", "Critical", 10, 35),
            ("recent", "Low", 21, 35),
            ("lower", "Critical", 30, 34),
        ] {
            retained.alert(Alert {
                id: id.into(),
                severity: severity.into(),
                risk: Some(risk),
                last,
                ..Default::default()
            });
        }
        let mut out = Analysis::default();
        retained.finish(&mut out);
        assert_eq!(out.alerts_omitted, 4);
        let kept = |id: &str| out.alerts.iter().any(|a| a.id == id);
        assert!(kept("critical") && kept("recent") && kept("00003"));
        assert!(!kept("lower") && !kept("00002"));
    }
}
