use crate::{Config, Rule};

/// Initial values are analyst heuristics, never fitted probabilities.
pub fn rules() -> Vec<Rule> {
    let definitions = [
        (
            "Unknown Device",
            "No trusted identity for this device in the current session.",
            "Low",
            1.,
            86400,
            0.65,
            "device",
            "Verify the device with its owner before marking it trusted.",
        ),
        (
            "Abnormal Upload",
            "Bytes sent exceed the rolling median multiplier and robust upper limit.",
            "High",
            4.,
            300,
            0.80,
            "bytes_sent,baseline",
            "Compare the destination and timing with expected uploads.",
        ),
        (
            "Abnormal Download",
            "Bytes received exceed the rolling median multiplier and robust upper limit.",
            "Medium",
            4.,
            300,
            0.75,
            "bytes_received,baseline",
            "Check for scheduled software or firmware transfers.",
        ),
        (
            "New Destination",
            "A peer is absent from the established baseline.",
            "Low",
            1.,
            3600,
            0.60,
            "dst,baseline",
            "Confirm whether a vendor service or configuration changed.",
        ),
        (
            "DNS Query Spike",
            "Observed query count exceeds the per-minute limit.",
            "Medium",
            60.,
            300,
            0.80,
            "dns_query_count",
            "Review repeat lookups and resolver availability.",
        ),
        (
            "Excessive Destination Diversity",
            "Many distinct destination addresses in one minute.",
            "High",
            30.,
            300,
            0.80,
            "dst",
            "Check peer ownership and expected discovery behavior.",
        ),
        (
            "Unusual Service Port",
            "Unexpected service port for this device or a legacy plaintext service.",
            "Medium",
            1.,
            900,
            0.70,
            "dport,proto",
            "Check whether this service is necessary and expected.",
        ),
        (
            "Unusual Activity Time",
            "UTC hour absent from at least 30 previous clean minutes.",
            "Low",
            30.,
            3600,
            0.55,
            "ts,baseline",
            "Check the local time, automation schedules and time zone.",
        ),
        (
            "Excessive Failed Connections",
            "Failed connection summaries exceed the minute limit.",
            "High",
            10.,
            300,
            0.85,
            "state",
            "Verify service availability and inspect failed peers.",
        ),
        (
            "Known Malicious Indicator",
            "Observed address, domain or digest matches a local indicator.",
            "Critical",
            0.50,
            900,
            0.95,
            "indicator,src|dst|domain|hash|answers",
            "Verify the source, expiry and observation context before escalation.",
        ),
        (
            "Suspicious IP/MAC Change",
            "One address was observed with different unicast MACs within ten minutes.",
            "High",
            1.,
            600,
            0.75,
            "ip,mac,ts",
            "Check lease history, roaming and address randomization.",
        ),
        (
            "Unusual Periodic Communication",
            "Regular intervals of at least one second to one peer and service within a minute.",
            "Low",
            5.,
            900,
            0.55,
            "ts,dst,dport,proto",
            "Compare with known keepalives and update schedules.",
        ),
        (
            "Unexpected Protocol",
            "Transport protocol absent from the clean profile.",
            "Medium",
            1.,
            900,
            0.70,
            "proto,baseline",
            "Confirm that the device supports the observed protocol.",
        ),
        (
            "Sudden Connection Spike",
            "Distinct outgoing connections exceed the rolling median multiplier and robust limit.",
            "High",
            4.,
            300,
            0.85,
            "src,dst,sport,dport,proto,baseline",
            "Inspect service distribution and reconnection patterns.",
        ),
        (
            "Abnormal Outbound Traffic Ratio",
            "Sent-to-received byte ratio is elevated with at least 64 KiB sent.",
            "High",
            20.,
            300,
            0.75,
            "bytes_sent,bytes_received",
            "Review transfer purpose and verify both directions were captured.",
        ),
        (
            "Device Behavior Drift",
            "Multiple behavior dimensions diverge from the learned profile.",
            "Medium",
            2.,
            900,
            0.70,
            "baseline,dst|proto|dport|bytes_sent|bytes_received",
            "Review recent device updates before relearning a baseline.",
        ),
        (
            "Excessive DNS Failures",
            "High failure fraction among at least ten observed DNS responses.",
            "High",
            0.5,
            300,
            0.85,
            "dns_responses,rcode",
            "Check NXDOMAIN distribution, connectivity and DNS configuration.",
        ),
        (
            "Unusual Local Communication",
            "Unfamiliar private peer addresses in an established profile.",
            "Medium",
            3.,
            900,
            0.70,
            "dst,baseline",
            "Check new LAN devices and expected local discovery.",
        ),
        (
            "Suspicious Traffic Burst",
            "Packets in a ten-second bucket exceed the configured limit.",
            "High",
            1000.,
            300,
            0.80,
            "packet,ts",
            "Compare the burst with media streams or scheduled transfers.",
        ),
        (
            "Multiple Correlated Anomalies",
            "Several distinct enabled signals for this device in one minute.",
            "Critical",
            3.,
            600,
            0.90,
            "alerts,device,ts",
            "Review all linked observations together and document the outcome.",
        ),
    ];
    definitions
        .into_iter()
        .enumerate()
        .map(
            |(
                index,
                (name, description, severity, threshold, cooldown, confidence, fields, action),
            )| Rule {
                id: format!("IOT-{:03}", index + 1),
                name: name.into(),
                description: description.into(),
                severity: severity.into(),
                threshold,
                cooldown,
                confidence,
                required: fields.split(',').map(str::to_owned).collect(),
                action: action.into(),
                enabled: true,
            },
        )
        .collect()
}

pub fn configured_rules(config: &Config) -> Vec<Rule> {
    let mut rules = rules();
    for r in &mut rules {
        r.enabled = !config.disabled.contains(&r.id);
        if let Some(&n) = config.thresholds.get(&r.id) {
            if n.is_finite()
                && n > 0.0
                && (n <= 1.0 || !matches!(r.id.as_str(), "IOT-010" | "IOT-017"))
            {
                r.threshold = n;
            }
        }
    }
    rules
}
