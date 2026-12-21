use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use shared_core::Event;
use std::process::Stdio;
use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    net::IpAddr,
    path::{Path, PathBuf},
};
use tokio::{
    io::{AsyncBufReadExt, BufReader as AsyncReader},
    process::Command,
};

pub const MAX_EVENTS: usize = 25_000;
const MAX_BYTES: u64 = 128 * 1024 * 1024;
const MAX_LINE: u64 = 64 * 1024;
const KINDS: [&str; 9] = [
    "packet", "conn", "dns", "http", "ssl", "dhcp", "files", "notice", "weird",
];

pub fn validate(e: &mut Event) -> Result<()> {
    ensure!(
        (0..=253402300799999).contains(&e.ts),
        "Invalid UTC timestamp"
    );
    e.src = e
        .src
        .parse::<IpAddr>()
        .context("Invalid source address")?
        .to_string();
    e.dst = e
        .dst
        .parse::<IpAddr>()
        .context("Invalid destination address")?
        .to_string();
    ensure!(
        KINDS.contains(&e.kind.as_str())
            && !e.proto.is_empty()
            && e.proto.len() <= 24
            && e.proto
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
        "Invalid protocol or event kind"
    );
    e.proto.make_ascii_lowercase();
    ensure!(
        [
            Some(e.bytes),
            e.reply_bytes,
            e.packets,
            e.reply_packets,
            e.orig_ip_bytes,
            e.resp_ip_bytes
        ]
        .into_iter()
        .flatten()
        .all(|n| n <= 100_000_000_000),
        "Counter outside allowed range"
    );
    ensure!(
        e.duration
            .is_none_or(|d| d.is_finite() && (0.0..=31536000.).contains(&d)),
        "Invalid duration"
    );
    ensure!(e.answers.len() <= 64, "Too many DNS answers");
    for s in [
        &e.mac,
        &e.dst_mac,
        &e.domain,
        &e.state,
        &e.hostname,
        &e.hash,
        &e.qtype,
        &e.rcode,
    ]
    .into_iter()
    .flatten()
    .chain(e.answers.iter())
    {
        ensure!(
            s.len() <= 512 && !s.chars().any(char::is_control),
            "Invalid field length or control character"
        );
    }
    for mac in [&e.mac, &e.dst_mac].into_iter().flatten() {
        ensure!(
            mac.len() == 17
                && mac
                    .split([':', '-'])
                    .all(|x| x.len() == 2 && u8::from_str_radix(x, 16).is_ok()),
            "Invalid MAC address"
        );
    }
    ensure!(
        e.answers.iter().map(String::len).sum::<usize>() <= 2048,
        "Oversized DNS answer set"
    );
    Ok(())
}
fn epoch(t: f64) -> Result<i64> {
    ensure!(
        t.is_finite() && (0.0..253402300800.).contains(&t),
        "Invalid timestamp"
    );
    Ok((t * 1000.).round() as i64)
}
pub fn zeek(line: &str, hint: &str) -> Result<Event> {
    let v: Value = serde_json::from_str(line)?;
    let get = |keys: &[&str]| {
        keys.iter().find_map(|k| {
            v[*k]
                .as_str()
                .filter(|s| !s.is_empty() && *s != "-")
                .map(str::to_owned)
        })
    };
    let ip = |field: &str| v[field].as_array()?.first()?.as_str().map(str::to_owned);
    let kind = get(&["_path"]).unwrap_or_else(|| {
        if KINDS.contains(&hint) {
            return hint.to_string();
        }
        [
            ("query", "dns"),
            ("qtype_name", "dns"),
            ("host", "http"),
            ("server_name", "ssl"),
            ("assigned_addr", "dhcp"),
            ("note", "notice"),
            ("name", "weird"),
            ("fuid", "files"),
            ("conn_state", "conn"),
            ("orig_bytes", "conn"),
            ("orig_pkts", "conn"),
        ]
        .into_iter()
        .find_map(|(f, k)| v.get(f).map(|_| k))
        .unwrap_or("")
        .to_string()
    });
    ensure!(
        kind != "packet" && KINDS.contains(&kind.as_str()),
        "Unrecognized Zeek stream. Use conn.log, dns.log or an explicit _path"
    );
    let port = |k: &str| {
        v.get(k)
            .filter(|n| !n.is_null())
            .map(|n| {
                n.as_u64()
                    .and_then(|p| p.try_into().ok())
                    .context("Invalid Zeek port")
            })
            .transpose()
    };
    let counter = |k: &str| {
        v.get(k)
            .filter(|x| !x.is_null())
            .map(|x| x.as_u64().context("Invalid Zeek counter"))
            .transpose()
    };
    let conn = kind == "conn";
    let bytes = if conn { counter("orig_bytes")? } else { None };
    let mut e = Event {
        ts: epoch(v["ts"].as_f64().context("Missing numeric ts")?)?,
        start_seconds: v["ts"].as_f64(),
        orig_ip_bytes: if conn {
            counter("orig_ip_bytes")?
        } else {
            None
        },
        resp_ip_bytes: if conn {
            counter("resp_ip_bytes")?
        } else {
            None
        },
        src: get(&[
            "id.orig_h",
            "src",
            "assigned_addr",
            "client_addr",
            "requested_addr",
        ])
        .or_else(|| ip("tx_hosts"))
        .context("Missing original endpoint")?,
        dst: get(&["id.resp_h", "dst", "server_addr"])
            .or_else(|| ip("rx_hosts"))
            .context("Missing responder endpoint")?,
        sport: port("id.orig_p")?,
        dport: port("id.resp_p")?.or(port("p")?),
        mac: get(&["orig_l2_addr", "mac"]),
        dst_mac: get(&["resp_l2_addr"]),
        hostname: get(&["host_name", "client_fqdn"]),
        proto: get(&["proto"]).unwrap_or_else(|| kind.clone()),
        bytes: bytes.unwrap_or(0),
        bytes_missing: bytes.is_none(),
        reply_bytes: if conn { counter("resp_bytes")? } else { None },
        packets: if conn { counter("orig_pkts")? } else { None },
        reply_packets: if conn { counter("resp_pkts")? } else { None },
        duration: v
            .get("duration")
            .filter(|x| !x.is_null())
            .map(|x| x.as_f64().context("Invalid Zeek duration"))
            .transpose()?,
        state: if conn {
            get(&["conn_state"])
        } else {
            get(&["note", "name", "version", "method"])
        },
        domain: get(&["query", "server_name", "host"]),
        qtype: get(&["qtype_name"]),
        rcode: get(&["rcode_name"]),
        answers: v["answers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str())
            .filter(|x| x.parse::<IpAddr>().is_ok())
            .map(str::to_owned)
            .collect(),
        hash: get(&["sha256", "sha1", "md5"]),
        kind,
    };
    validate(&mut e)?;
    Ok(e)
}

fn text_events(path: &Path, format: &str, limit: usize) -> Result<Vec<Event>> {
    let mut rows = Vec::new();
    let mut file = BufReader::new(File::open(path)?.take(MAX_BYTES + 1));
    if format == "csv" {
        let mut csv = csv::ReaderBuilder::new()
            .trim(csv::Trim::All)
            .from_reader(file);
        let header = csv.headers()?.clone();
        ensure!(
            header.iter().eq([
                "ts", "src", "dst", "sport", "dport", "proto", "bytes", "mac", "dst_mac", "domain",
                "qtype", "rcode"
            ]),
            "Expected ts,src,dst,sport,dport,proto,bytes,mac,dst_mac,domain,qtype,rcode"
        );
        for (i, record) in csv.records().enumerate() {
            ensure!(rows.len() < limit, "Session exceeds 25,000 observations");
            let r = record?;
            let val = |i: usize| (!r[i].is_empty()).then(|| r[i].to_string());
            let port = |i: usize| val(i).map(|s| s.parse::<u16>()).transpose();
            let mut e = Event {
                ts: r[0].parse()?,
                src: r[1].to_string(),
                dst: r[2].to_string(),
                sport: port(3)?,
                dport: port(4)?,
                proto: r[5].to_string(),
                bytes: r[6].parse()?,
                packets: Some(1),
                mac: val(7),
                dst_mac: val(8),
                domain: val(9),
                qtype: val(10),
                rcode: val(11),
                kind: "packet".into(),
                ..Default::default()
            };
            validate(&mut e).with_context(|| format!("CSV row {}", i + 2))?;
            rows.push(e);
        }
    } else {
        let hint = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .split('.')
            .next()
            .unwrap_or("");
        let mut line = String::new();
        let mut n = 0;
        loop {
            n += 1;
            line.clear();
            let size = (&mut file).take(MAX_LINE + 1).read_line(&mut line)?;
            if size == 0 {
                break;
            }
            ensure!(size as u64 <= MAX_LINE, "Line {n} exceeds 64 KiB");
            if line.trim().is_empty() {
                continue;
            }
            ensure!(rows.len() < limit, "Session exceeds 25,000 observations");
            rows.push(
                zeek(line.trim_start_matches('\u{feff}'), hint)
                    .with_context(|| format!("Zeek row {n}"))?,
            );
        }
    }
    Ok(rows)
}

pub fn wireshark(tool: &str) -> Result<Command> {
    #[cfg(windows)]
    let path = PathBuf::from(r"C:\Program Files\Wireshark").join(format!("{tool}.exe"));
    #[cfg(not(windows))]
    let path = PathBuf::from("/usr/bin").join(tool);
    ensure!(
        path.is_file(),
        "{tool} unavailable. Install Wireshark in the standard location."
    );
    #[allow(unused_mut)]
    let mut cmd = Command::new(path);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    cmd.kill_on_drop(true)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    Ok(cmd)
}
pub fn projection(cmd: &mut Command) {
    cmd.args([
        "-n",
        "-l",
        "-T",
        "fields",
        "-E",
        "occurrence=f",
        "-E",
        "escape=y",
        "-Y",
        "ip or ipv6",
    ]);
    for f in [
        "frame.time_epoch",
        "ip.src",
        "ipv6.src",
        "ip.dst",
        "ipv6.dst",
        "tcp.srcport",
        "udp.srcport",
        "tcp.dstport",
        "udp.dstport",
        "ip.proto",
        "ipv6.nxt",
        "frame.len",
        "eth.src",
        "eth.dst",
        "dns.qry.name",
        "dns.qry.type",
        "dns.flags.rcode",
        "dns.a",
        "dns.aaaa",
        "tcp.flags.reset",
        "tls.handshake.extensions_server_name",
        "http.host",
    ] {
        cmd.args(["-e", f]);
    }
}
pub fn packet(line: &str) -> Result<Event> {
    let v: Vec<_> = line.trim_end_matches('\r').split('\t').collect();
    ensure!(v.len() == 22, "Unexpected TShark field count");
    let one = |i: usize| (!v[i].is_empty()).then(|| v[i].to_owned());
    let pair = |i: usize| one(i).or_else(|| one(i + 1));
    let typ = |i: usize, items: &[(&str, &str)]| {
        one(i).map(|s| {
            items
                .iter()
                .find(|p| p.0 == s)
                .map_or(s, |p| p.1.to_string())
        })
    };
    let mut e = Event {
        ts: epoch(v[0].parse()?)?,
        src: pair(1).context("Missing source")?,
        dst: pair(3).context("Missing destination")?,
        sport: pair(5).map(|x| x.parse()).transpose()?,
        dport: pair(7).map(|x| x.parse()).transpose()?,
        proto: match pair(9).as_deref() {
            Some("6") => "tcp",
            Some("17") => "udp",
            Some("1") => "icmp",
            Some("58") => "icmpv6",
            Some("47") => "gre",
            Some("50") => "esp",
            Some(p) => p,
            None => "ip",
        }
        .into(),
        bytes: v[11].parse()?,
        packets: Some(1),
        mac: one(12),
        dst_mac: one(13),
        domain: one(14).or_else(|| pair(20)),
        qtype: typ(
            15,
            &[
                ("1", "A"),
                ("28", "AAAA"),
                ("5", "CNAME"),
                ("12", "PTR"),
                ("16", "TXT"),
                ("65", "HTTPS"),
            ],
        ),
        rcode: typ(
            16,
            &[
                ("0", "NOERROR"),
                ("2", "SERVFAIL"),
                ("3", "NXDOMAIN"),
                ("5", "REFUSED"),
            ],
        ),
        answers: [one(17), one(18)].into_iter().flatten().collect(),
        state: (v[19] == "1").then(|| "RST".into()),
        kind: "packet".into(),
        ..Default::default()
    };
    validate(&mut e)?;
    Ok(e)
}

async fn pcap(path: &Path, limit: usize) -> Result<Vec<Event>> {
    let mut magic = [0; 4];
    File::open(path)?.read_exact(&mut magic)?;
    ensure!(
        matches!(
            u32::from_be_bytes(magic),
            0x0a0d0d0a | 0xa1b2c3d4 | 0xd4c3b2a1 | 0xa1b23c4d | 0x4d3cb2a1
        ),
        "Invalid PCAP or PCAPNG header"
    );
    let mut cmd = wireshark("tshark")?;
    cmd.arg("-r").arg(path);
    projection(&mut cmd);
    let mut child = cmd.spawn()?;
    let mut lines = AsyncReader::new(child.stdout.take().context("Capture pipe")?).lines();
    let mut rows = Vec::new();
    while let Some(line) = lines.next_line().await? {
        ensure!(
            rows.len() < limit,
            "Session exceeds 25,000 observations. Split the capture."
        );
        rows.push(packet(&line)?);
    }
    ensure!(
        child.wait().await?.success(),
        "TShark could not decode this capture"
    );
    Ok(rows)
}

pub async fn load(paths: Vec<PathBuf>) -> Result<(Vec<Event>, u64)> {
    ensure!(
        !paths.is_empty() && paths.len() <= 32,
        "Select 1 to 32 files"
    );
    let mut size = 0;
    let mut rows = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for path in paths {
        ensure!(
            path.is_absolute()
                && !path
                    .components()
                    .any(|p| matches!(p, std::path::Component::ParentDir)),
            "Use an absolute local path"
        );
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_file()
                && !meta.is_symlink()
                && meta.len() <= MAX_BYTES
                && seen.insert(path.canonicalize()?),
            "Invalid, repeated or oversized file"
        );
        size += meta.len();
        ensure!(size <= MAX_BYTES, "Import limit is 128 MiB");
        let kind = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let remaining = MAX_EVENTS - rows.len();
        let batch = match kind.as_str() {
            "pcap" | "pcapng" => {
                tokio::time::timeout(std::time::Duration::from_secs(90), pcap(&path, remaining))
                    .await
                    .context("Capture decoding timed out")??
            }
            "log" | "json" | "jsonl" | "ndjson" | "csv" => {
                tokio::task::spawn_blocking(move || text_events(&path, &kind, remaining)).await??
            }
            _ => bail!("Unsupported file type"),
        };
        ensure!(
            !batch.is_empty(),
            "A selected file has no supported IP observations"
        );
        rows.extend(batch);
    }
    rows.sort_by_key(|e| e.ts);
    Ok((rows, size))
}
