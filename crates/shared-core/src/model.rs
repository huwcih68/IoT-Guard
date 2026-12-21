use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Normalized observation. No packet payload or source-specific executable data.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Event {
    pub ts: i64,
    pub start_seconds: Option<f64>,
    pub orig_ip_bytes: Option<u64>,
    pub resp_ip_bytes: Option<u64>,
    pub src: String,
    pub dst: String,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub proto: String,
    pub bytes: u64,
    pub bytes_missing: bool,
    pub reply_bytes: Option<u64>,
    pub packets: Option<u64>,
    pub reply_packets: Option<u64>,
    pub duration: Option<f64>,
    pub state: Option<String>,
    pub mac: Option<String>,
    pub dst_mac: Option<String>,
    pub domain: Option<String>,
    pub qtype: Option<String>,
    pub rcode: Option<String>,
    pub answers: Vec<String>,
    pub kind: String,
    pub hash: Option<String>,
    pub hostname: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Indicator {
    pub value: String,
    pub confidence: f64,
    pub source: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub disabled: Vec<String>,
    pub trusted: Vec<String>,
    /// Caller supplies only unexpired, validated indicators.
    pub indicators: Vec<Indicator>,
    pub weights: [f64; 3],
    pub thresholds: HashMap<String, f64>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            disabled: vec![],
            trusted: vec![],
            indicators: vec![],
            weights: [0.45, 0.35, 0.20],
            thresholds: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Analysis {
    pub devices: Vec<Device>,
    pub alerts: Vec<Alert>,
    pub windows: Vec<Window>,
    pub event_devices: Vec<Vec<String>>,
    pub windows_omitted: u64,
    pub alerts_omitted: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub ips: Vec<String>,
    pub first: i64,
    pub last: i64,
    pub sent: u64,
    pub received: u64,
    /// At least one known counter in this direction, including an observed zero.
    pub sent_observed: bool,
    pub received_observed: bool,
    pub risk: Option<u8>,
    pub completeness: f64,
    pub baseline: String,
    pub randomized: bool,
    pub identity_confidence: f64,
    pub risk_detail: Risk,
    pub profile: Profile,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub samples: u64,
    pub avg_sent: Option<f64>,
    pub avg_received: Option<f64>,
    pub avg_packet_rate: Option<f64>,
    pub avg_connections: Option<f64>,
    pub domains: Vec<String>,
    pub destinations: Vec<String>,
    pub ports: Vec<u16>,
    pub hours: Vec<u8>,
    pub protocols: Vec<String>,
    pub protocol_distribution: BTreeMap<String, f64>,
    pub sent: Stats,
    pub received: Stats,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Stats {
    pub median: Option<f64>,
    pub p95: Option<f64>,
    pub mad: Option<f64>,
    pub ewma: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Risk {
    pub score: Option<u8>,
    pub rule: Option<f64>,
    pub anomaly: Option<f64>,
    pub intelligence: Option<f64>,
    pub contributions: [Option<f64>; 3],
    pub completeness: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Alert {
    pub id: String,
    pub ts: i64,
    pub last: i64,
    pub device: String,
    pub ip: String,
    pub rule: String,
    pub name: String,
    pub severity: String,
    pub confidence: f64,
    pub evidence: String,
    pub action: String,
    pub risk: Option<u8>,
    pub count: u64,
    pub event_index: usize,
    pub group: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub severity: String,
    pub threshold: f64,
    pub cooldown: u64,
    pub required: Vec<String>,
    pub action: String,
    pub confidence: f64,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Window {
    pub device: String,
    pub start: i64,
    pub seconds: u64,
    pub sent: u64,
    pub received: u64,
    pub packets_sent: Option<u64>,
    pub packets_received: Option<u64>,
    pub upload_rate: Option<f64>,
    pub download_rate: Option<f64>,
    pub packet_rate: Option<f64>,
    pub unique_destination_ips: u64,
    pub unique_destination_ports: u64,
    pub unique_domains: Option<u64>,
    pub dns_query_count: Option<u64>,
    pub dns_failure_ratio: Option<f64>,
    pub dns_responses: u64,
    pub nxdomain_ratio: Option<f64>,
    pub dns_signals: Vec<String>,
    pub dns_pattern_examples: Vec<String>,
    pub tcp_connections: Option<u64>,
    pub udp_packets: Option<u64>,
    pub icmp_packets: Option<u64>,
    pub average_packet_size: Option<f64>,
    pub packet_size_std: Option<f64>,
    pub connection_duration: Option<f64>,
    pub failed_connections: Option<u64>,
    pub new_destination_count: u64,
    pub new_domain_count: Option<u64>,
    pub upload_download_ratio: Option<f64>,
    pub protocol_distribution: BTreeMap<String, u64>,
    pub inter_arrival_time: Option<f64>,
    pub hour_sin: f64,
    pub hour_cos: f64,
    pub day_of_week: u8,
    pub missing: BTreeMap<String, String>,
}
