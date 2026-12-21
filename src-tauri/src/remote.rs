use anyhow::{Context, Result, ensure};
use iotguard_sensor::{Collector, MAX_ROWS, acknowledge, bind, project, receive};
use shared_core::Event;
use std::{env, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};

fn decode(data: &[u8], allow_dns: bool) -> Result<Vec<Event>> {
    let mut events = Vec::new();
    for line in std::str::from_utf8(data)?.lines() {
        ensure!(events.len() < MAX_ROWS, "Too many rows in sensor batch");
        let metadata = project(line, allow_dns)?;
        events.push(crate::parsers::zeek(&metadata, "")?);
    }
    ensure!(!events.is_empty(), "Empty sensor batch");
    Ok(events)
}

async fn session<T: AsyncRead + AsyncWrite + Unpin>(
    state: &crate::App,
    stream: &mut T,
    dns: bool,
) -> Result<()> {
    let mut current: Option<(String, usize)> = None;
    loop {
        let frame = receive(stream).await?;
        if !frame.is_empty() {
            let events = decode(&frame, dns)?;
            let count = events.len();
            let size = frame.len() as u64;
            if let Some((id, total)) = current
                .as_mut()
                .filter(|(_, n)| *n + count <= crate::parsers::MAX_EVENTS)
            {
                // An empty name denotes append-only. The writer checks existence
                // in the transaction, so a deleted session cannot be recreated.
                state.append(id, "", "Remote", events, size).await?;
                *total += count;
            } else {
                let name = format!("Zeek · {} UTC ms", events[0].ts);
                let id = state.ingest(name, "Remote", events, size).await?;
                current = Some((id, count));
            }
        }
        acknowledge(stream).await?;
    }
}

/// Explicit opt-in. One pinned sensor, a single writer and bounded per-frame memory.
pub async fn listen(state: Arc<crate::App>) -> Result<()> {
    let Some(address) = env::var_os("IOTGUARD_SENSOR_BIND") else {
        return Ok(());
    };
    let address = address.to_str().context("Invalid collector address")?;
    let dns = env::var("IOTGUARD_SENSOR_DNS").is_ok_and(|s| s == "1");
    state.sensor.lock().await.remote = "Sensor Unavailable".into();
    let collector = Collector::new(&crate::root().join(".data/sensor"))?;
    let listener = bind(address).await?;
    loop {
        state.sensor.lock().await.remote = "Disconnected".into();
        let (socket, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(error) => {
                state.sensor.lock().await.remote = "Sensor Unavailable".into();
                return Err(error.into());
            }
        };
        state.sensor.lock().await.remote = "Connecting".into();
        let Ok(mut stream) = collector.accept(socket).await else {
            tracing::warn!("Rejected unauthenticated sensor connection");
            continue;
        };
        state.sensor.lock().await.remote = "Connected".into();
        if session(&state, &mut stream, dns).await.is_err() {
            tracing::info!("Sensor disconnected or batch rejected");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn remote_ack_after_commit_append_and_delete_guard() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let state = crate::App::open(&directory.path().join("telemetry.sqlite")).await?;
        let (mut server, mut client) = tokio::io::duplex(4096);
        let receiver = state.clone();
        let task = tokio::spawn(async move { session(&receiver, &mut server, false).await });
        let input = br#"{"ts":20,"id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.2","orig_bytes":100,"resp_bytes":5}"#;
        iotguard_sensor::send(&mut client, &[]).await?;
        for total in [105_i64, 210] {
            iotguard_sensor::send(&mut client, input).await?;
            let totals: Vec<i64> =
                sqlx::query_scalar("SELECT bytes FROM monitoring_sessions WHERE source='Remote'")
                    .fetch_all(&state.pool)
                    .await?;
            assert_eq!(totals, vec![total]);
        }
        sqlx::query("DELETE FROM monitoring_sessions WHERE source='Remote'")
            .execute(&state.pool)
            .await?;
        assert!(iotguard_sensor::send(&mut client, input).await.is_err());
        assert!(task.await?.is_err());
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM network_flows")
            .fetch_one(&state.pool)
            .await?;
        assert_eq!(remaining, 0);
        state.pool.close().await;
        Ok(())
    }

    #[test]
    fn collector_revalidates_zeek_before_ingestion() {
        let row=br#"{"ts":10.0001,"id.orig_h":"10.1.1.1","id.resp_h":"192.0.2.3","orig_bytes":30,"orig_ip_bytes":82,"resp_ip_bytes":95,"password":"omitted"}"#;
        let parsed = decode(row, false).unwrap();
        assert_eq!(parsed[0].bytes, 30);
        assert_eq!(parsed[0].ts, 10000);
        assert_eq!(parsed[0].start_seconds, Some(10.0001));
        assert_eq!(parsed[0].orig_ip_bytes, Some(82));
        assert_eq!(parsed[0].resp_ip_bytes, Some(95));
        assert!(!serde_json::to_string(&parsed).unwrap().contains("omitted"));
        assert!(decode(b"not json", false).is_err());
        let dns =
            br#"{"ts":10,"id.orig_h":"10.1.1.1","id.resp_h":"192.0.2.3","query":"example.test"}"#;
        assert!(decode(dns, false).is_err());
        assert_eq!(decode(dns, true).unwrap()[0].kind, "dns");
    }
}
