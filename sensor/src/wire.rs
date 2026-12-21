use anyhow::{Context, Result, ensure};
use serde_json::{Map, Value};
use std::{net::IpAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

pub const MAX_LINE: usize = 8192;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const MAX_ROWS: usize = 2000;
const ACK: u8 = 0x06;

fn token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 24
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Return only approved metadata. Calling this again at the receiver enforces
/// exactly the same policy even if a client submits its own JSON.
pub fn project(line: &str, dns: bool) -> Result<String> {
    ensure!(line.len() <= MAX_LINE, "Line exceeds 8 KiB");
    let value: Value = serde_json::from_str(line)?;
    let input = value.as_object().context("Expected a Zeek JSON object")?;
    let hint = if input.contains_key("query") {
        "dns"
    } else if input.contains_key("conn_state")
        || input.contains_key("orig_bytes")
        || input.contains_key("orig_pkts")
    {
        "conn"
    } else {
        ""
    };
    let kind = input.get("_path").and_then(Value::as_str).unwrap_or(hint);
    ensure!(
        kind == "conn" || (dns && kind == "dns"),
        "Only conn is enabled by default. DNS needs explicit opt-in"
    );
    let mut output = Map::new();
    output.insert("_path".into(), kind.into());
    let ts = value["ts"].as_f64().context("Missing numeric timestamp")?;
    ensure!((0.0..253402300800.).contains(&ts), "Invalid timestamp");
    output.insert("ts".into(), value["ts"].clone());
    for field in ["id.orig_h", "id.resp_h"] {
        let addr: IpAddr = value[field].as_str().context("Missing address")?.parse()?;
        output.insert(field.into(), addr.to_string().into());
    }
    for field in ["id.orig_p", "id.resp_p"] {
        if let Some(n) = input.get(field) {
            ensure!(n.as_u64().is_some_and(|p| p <= 65535), "Invalid port");
            output.insert(field.into(), n.clone());
        }
    }
    let tokens: &[&str] = if kind == "dns" {
        &["proto", "qtype_name", "rcode_name"]
    } else {
        &["proto", "conn_state"]
    };
    for &field in tokens {
        if let Some(s) = input.get(field) {
            ensure!(s.as_str().is_some_and(token), "Invalid metadata token");
            output.insert(field.into(), s.clone());
        }
    }
    if kind == "conn" {
        for field in [
            "orig_bytes",
            "resp_bytes",
            "orig_ip_bytes",
            "resp_ip_bytes",
            "orig_pkts",
            "resp_pkts",
        ] {
            if let Some(n) = input.get(field) {
                ensure!(
                    n.as_u64().is_some_and(|v| v <= 100_000_000_000),
                    "Invalid counter"
                );
                output.insert(field.into(), n.clone());
            }
        }
        if let Some(n) = input.get("duration") {
            ensure!(
                n.as_f64().is_some_and(|v| (0.0..=31536000.).contains(&v)),
                "Invalid duration"
            );
            output.insert("duration".into(), n.clone());
        }
    } else {
        let query = value["query"].as_str().context("Missing DNS query")?;
        ensure!(
            !query.is_empty()
                && query.len() <= 254
                && query
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
            "Invalid DNS name"
        );
        output.insert("query".into(), query.into());
        if let Some(answers) = value["answers"].as_array() {
            let addresses: Vec<_> = answers
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .take(32)
                .map(|a| Value::String(a.to_string()))
                .collect();
            output.insert("answers".into(), addresses.into());
        }
    }
    Ok(serde_json::to_string(&output)?)
}

/// Each frame is committed as a unit before the receiver acknowledges it.
/// A zero-size frame is a heartbeat and carries no observation.
pub async fn receive<T: AsyncRead + Unpin>(io: &mut T) -> Result<Vec<u8>> {
    timeout(Duration::from_secs(35), async {
        let size = io.read_u32().await? as usize;
        ensure!(size <= MAX_FRAME, "Oversize metadata frame");
        let mut data = vec![0; size];
        io.read_exact(&mut data).await?;
        Ok(data)
    })
    .await?
}

pub async fn acknowledge<T: AsyncWrite + Unpin>(io: &mut T) -> Result<()> {
    timeout(Duration::from_secs(5), async {
        io.write_u8(ACK).await?;
        io.flush().await
    })
    .await??;
    Ok(())
}

pub async fn send<T: AsyncWrite + AsyncRead + Unpin>(io: &mut T, data: &[u8]) -> Result<()> {
    ensure!(data.len() <= MAX_FRAME, "Oversize outgoing frame");
    timeout(Duration::from_secs(60), async {
        io.write_u32(data.len() as u32).await?;
        io.write_all(data).await?;
        io.flush().await?;
        ensure!(io.read_u8().await? == ACK, "Batch was not acknowledged");
        Ok(())
    })
    .await?
}
