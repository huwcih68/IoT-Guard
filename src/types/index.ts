export interface Observation {
  bytes_missing?: boolean;
  ts: number;
  src: string;
  dst: string;
  sport: number | null;
  dport: number | null;
  proto: string;
  bytes: number;
  reply_bytes: number | null;
  packets: number | null;
  reply_packets: number | null;
  duration: number | null;
  state: string | null;
  mac: string | null;
  dst_mac: string | null;
  domain: string | null;
  qtype: string | null;
  rcode: string | null;
  answers: string[];
  kind: string;
  hash: string | null;
  hostname: string | null;
}
export interface Device {
  id: string;
  name: string;
  ip: string;
  mac: string | null;
  hostname: string | null;
  ips: string[];
  first: number;
  last: number;
  sent: number | null;
  received: number | null;
  risk: number | null;
  completeness: number;
  baseline: string;
  trusted: boolean;
  tags: string[];
  randomized?: boolean;
  identity_confidence?: number;
  risk_detail?: {
    score: number | null;
    rule: number | null;
    anomaly: number | null;
    intelligence: number | null;
    contributions: (number | null)[];
    completeness: number;
  };
  profile?: {
    samples: number;
    avg_sent: number | null;
    avg_received: number | null;
    avg_packet_rate: number | null;
    avg_connections: number | null;
    domains: string[];
    destinations: string[];
    ports: number[];
    hours: number[];
    protocols: string[];
  };
}
export interface Alert {
  id: string;
  ts: number;
  device: string;
  ip: string;
  rule: string;
  name: string;
  severity: string;
  confidence: number;
  evidence: string;
  action: string;
  risk: number | null;
  count: number;
  status: string;
  note: string;
  event_index?: number;
  last?: number;
  group?: string;
}
export interface FeatureWindow {
  dns_signals?: string[];
  dns_pattern_examples?: string[];
  device: string;
  start: number;
  seconds: number;
  sent: number | null;
  received: number | null;
  [field: string]: unknown;
}
export interface Rule {
  id: string;
  name: string;
  description: string;
  severity: string;
  threshold: number;
  cooldown: number;
  required: string[];
  action: string;
  confidence?: number;
  enabled?: boolean;
}
export interface Session {
  id: string;
  name: string;
  source: string;
  start: number;
  end: number;
  devices: number;
  packets: number | null;
  bytes: number | null;
  alerts: number;
  size: number;
}
export interface Sensor {
  remote_configured?: boolean;
  job_progress?: string;
  state: string;
  interfaces: string[];
  running: boolean;
  paused: boolean;
  interface: string | null;
  error: string | null;
  training: string;
  validation: string;
  remote: string;
}
export interface Indicator {
  updated?: number;
  value: string;
  source: string;
  confidence: number;
  expires: number | null;
}
export interface Model {
  id: string;
  version: string;
  dataset: string;
  status: string;
  trained_at: string;
  features: string[];
  training_seconds: number;
  size_bytes: number;
  metrics: Partial<
    Record<
      "accuracy" | "precision" | "recall" | "f1" | "fpr" | "inference_us",
      number
    >
  > & {
    confusion_matrix?: number[][];
  };
  importance: Record<string, number>;
  threshold: number;
  sha256: string;
}
export interface Settings {
  disabled?: string[];
  weights?: number[];
  thresholds?: Record<string, number>;
  [field: string]: unknown;
}
export interface Snapshot {
  datasets?: { name: string; raw: boolean; processed: boolean }[];
  offline?: {
    active: string | null;
    previous: string | null;
    predictions: {
      origin: string;
      ts: number;
      score: number;
      threshold: number;
      flagged: boolean;
      model: string;
      connections: number;
    }[];
    compatible: boolean;
  };
  history?: { job: string; started: number; status: string }[];
  alerts_omitted?: number;
  windows_omitted?: number;
  sessions: Session[];
  active: string | null;
  devices: Device[];
  events: Observation[];
  alerts: Alert[];
  windows: FeatureWindow[];
  rules: Rule[];
  settings: Settings;
  indicators: Indicator[];
  models: Model[];
  sensor: Sensor;
}
export interface Request {
  model?: "random_forest" | "autoencoder";
  op:
    | "activate"
    | "rollback"
    | "score"
    | "import_model"
    | "import_indicators"
    | "snapshot"
    | "import"
    | "delete"
    | "rename"
    | "reanalyze"
    | "device"
    | "alert"
    | "settings"
    | "indicator"
    | "remove_indicator"
    | "interfaces"
    | "start"
    | "pause"
    | "resume"
    | "stop"
    | "train"
    | "cancel_train"
    | "validate"
    | "verify"
    | "export";
  id?: string;
  ids?: string[];
  device?: string;
  name?: string;
  trusted?: boolean;
  tags?: string[];
  status?: string;
  note?: string;
  settings?: Settings;
  indicator?: Indicator;
  value?: string;
  interface?: string;
  format?: "csv" | "json" | "pdf";
  content?: string;
}
export const empty: Snapshot = {
  sessions: [],
  active: null,
  devices: [],
  events: [],
  alerts: [],
  windows: [],
  rules: [],
  settings: {},
  indicators: [],
  models: [],
  sensor: {
    state: "Sensor Unavailable",
    interfaces: [],
    running: false,
    paused: false,
    interface: null,
    error: null,
    training: "Idle",
    validation: "",
    remote: "Disconnected",
  },
};
