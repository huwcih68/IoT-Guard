//! Offline IoT-23 v1 aggregation. Never substitute payload or frame lengths for IP bytes.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use shared_core::Event;
use std::{collections::BTreeMap, net::IpAddr, path::Path};

#[derive(Debug, Serialize)]
pub struct Prediction {
    pub origin: String,
    pub ts: i64,
    pub score: f64,
    pub threshold: f64,
    pub flagged: bool,
    pub model: String,
    pub connections: u64,
}

type Windows = BTreeMap<(i64, IpAddr), [f64; 10]>;

// Borrow only the model inputs so preflight can use the snapshot without cloning
// observations, constructing feature windows or querying the event ledger again.
#[derive(Deserialize)]
struct Connection<'a> {
    ts: i64,
    src: &'a str,
    dst: &'a str,
    proto: &'a str,
    state: Option<&'a str>,
    start_seconds: Option<f64>,
    duration: Option<f64>,
    packets: Option<u64>,
    reply_packets: Option<u64>,
    orig_ip_bytes: Option<u64>,
    resp_ip_bytes: Option<u64>,
}

impl<'a> From<&'a Event> for Connection<'a> {
    fn from(row: &'a Event) -> Self {
        Self {
            ts: row.ts,
            src: &row.src,
            dst: &row.dst,
            proto: &row.proto,
            state: row.state.as_deref(),
            start_seconds: row.start_seconds,
            duration: row.duration,
            packets: row.packets,
            reply_packets: row.reply_packets,
            orig_ip_bytes: row.orig_ip_bytes,
            resp_ip_bytes: row.resp_ip_bytes,
        }
    }
}

pub(crate) fn compatible(rows: &serde_json::Value) -> bool {
    let Some(events) = rows.as_array() else {
        return false;
    };
    if events.len() > crate::parsers::MAX_EVENTS {
        return false;
    }
    let mut found = false;
    for row in events {
        match row.get("kind").and_then(serde_json::Value::as_str) {
            Some("conn") => {
                let Ok(connection) = Connection::deserialize(row) else {
                    return false;
                };
                if features(connection).is_err() {
                    return false;
                }
                found = true;
            }
            Some("packet") | None => return false,
            _ => {}
        }
    }
    found
}

fn features(row: Connection<'_>) -> Result<((i64, IpAddr), [f64; 10])> {
    let origin = row
        .src
        .parse::<IpAddr>()
        .context("Missing or invalid id.orig_h")?;
    row.dst
        .parse::<IpAddr>()
        .context("Missing or invalid id.resp_h")?;
    let start = row
        .start_seconds
        .context("Missing original Zeek ts. Reimport conn.log")?;
    ensure!(
        (0.0..253402300800.).contains(&start)
            && (0..=253402300799999).contains(&row.ts)
            && (start * 1000.).round() as i64 == row.ts,
        "Inconsistent Zeek ts"
    );
    let tx = row.packets.context("Missing orig_pkts")?;
    let rx = row.reply_packets.context("Missing resp_pkts")?;
    let sent = row
        .orig_ip_bytes
        .context("Missing orig_ip_bytes. Payload bytes do not satisfy this model")?;
    let received = row
        .resp_ip_bytes
        .context("Missing resp_ip_bytes. Payload bytes do not satisfy this model")?;
    // At 25k rows this keeps all integer aggregates below 2^53.
    ensure!(
        [tx, rx, sent, received]
            .into_iter()
            .all(|x| x <= 100_000_000_000),
        "Zeek counter out of range"
    );
    let state = row.state.context("Missing conn_state")?;
    ensure!(
        matches!(
            state,
            "S0" | "S1"
                | "S2"
                | "S3"
                | "SF"
                | "REJ"
                | "RSTO"
                | "RSTR"
                | "RSTOS0"
                | "RSTRH"
                | "SH"
                | "SHR"
                | "OTH"
        ),
        "Unsupported conn_state"
    );
    let failed = matches!(state, "S0" | "REJ" | "RSTOS0" | "RSTRH" | "SH" | "SHR");
    let proto = row.proto;
    ensure!(
        matches!(proto, "tcp" | "udp" | "icmp"),
        "Expected Zeek proto tcp, udp or icmp"
    );
    let duration = match row.duration {
        Some(d) if (0.0..=31_536_000.).contains(&d) => d,
        None if tx + rx == 1 => 0.0,
        _ => bail!("Missing or invalid duration for a multi-packet connection"),
    };
    let closed = start + duration;
    ensure!(closed < 253402300800., "Invalid connection end");
    let minute = (closed / 60.).floor() as i64 * 60_000;
    let values = [
        1.,
        sent as f64,
        received as f64,
        tx as f64,
        rx as f64,
        u8::from(failed) as f64,
        u8::from(proto == "tcp") as f64,
        u8::from(proto == "udp") as f64,
        u8::from(proto == "icmp") as f64,
        duration,
    ];
    Ok(((minute, origin), values))
}

fn aggregate(events: &[Event]) -> Result<Windows> {
    ensure!(
        events.len() <= crate::parsers::MAX_EVENTS,
        "Offline session exceeds event limit"
    );
    let mut windows = Windows::new();
    for (index, e) in events.iter().enumerate() {
        ensure!(
            e.kind != "packet",
            "Packet metadata cannot be combined with model inputs"
        );
        if e.kind == "conn" {
            // An invalid connection poisons its window. Reject the session instead of scoring a partial view.
            let (key, values) = features(Connection::from(e)).map_err(|err| {
                anyhow::anyhow!("Incompatible Zeek connection {}: {err}", index + 1)
            })?;
            let window = windows.entry(key).or_default();
            for (sum, value) in window.iter_mut().zip(values) {
                *sum += value;
            }
        }
    }
    ensure!(
        !windows.is_empty(),
        "Import Zeek conn.log with IP byte and packet counters for offline inference"
    );
    Ok(windows)
}

pub fn score(dir: &Path, events: &[Event], model: &str) -> Result<Vec<Prediction>> {
    ensure!(
        matches!(model, "random_forest" | "autoencoder"),
        "Unsupported offline model"
    );
    let windows = aggregate(events)?;
    let run =
        |threshold: f64, predict: &dyn Fn(&[f64; 10]) -> Result<f64>| -> Result<Vec<Prediction>> {
            windows
                .iter()
                .map(|(&(ts, origin), features)| {
                    let value = predict(features)?;
                    ensure!(value.is_finite() && value >= 0., "Invalid model output");
                    Ok(Prediction {
                        origin: origin.to_string(),
                        ts,
                        score: value,
                        threshold,
                        flagged: value >= threshold,
                        model: model.to_owned(),
                        connections: features[0] as u64,
                    })
                })
                .collect()
        };
    if model == "random_forest" {
        let forest = crate::forest::load(dir)?;
        run(forest.threshold, &|x| forest.score(x))
    } else {
        let ae = crate::inference::load_ae(dir)?;
        run(ae.threshold, &|x| ae.score(x))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    #[derive(Deserialize)]
    struct Reference {
        ts: i64,
        origin: String,
        input: [f64; 10],
        index: usize,
    }
    #[derive(Deserialize)]
    struct Expected {
        random_forest: Vec<f64>,
        autoencoder: Vec<f64>,
    }
    #[derive(Deserialize)]
    struct Inputs {
        vectors: Vec<([f64; 10], f64)>,
    }

    fn dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ml/models")
    }
    fn sample_run() -> Result<bool> {
        let registry: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir().join("model_registry.json"))?)?;
        Ok(registry["mode"] == "sample")
    }
    fn expected() -> Result<Expected> {
        Ok(serde_json::from_slice(&std::fs::read(
            dir().join("holdout_scores.json"),
        )?)?)
    }
    fn sample() -> Result<Vec<Event>> {
        include_str!("../../tests/fixtures/zeek-ml.jsonl")
            .lines()
            .map(|row| crate::parsers::zeek(row, "conn"))
            .collect()
    }
    fn agrees(x: f64, y: f64, threshold: f64) {
        assert!((x - y).abs() <= 1e-7 * (1. + y.abs()), "score {x} vs {y}");
        assert_eq!(x >= threshold, y >= threshold);
    }

    #[test]
    fn preflight_and_scoring_match_training_boundaries() -> Result<()> {
        use serde_json::Value;
        let cases: Value = serde_json::from_str(include_str!("../../ml/tests/zeek_contract.json"))?;
        for (name, expected) in [("valid", true), ("invalid", false)] {
            for change in cases[name].as_array().unwrap() {
                let mut input = cases["base"].clone();
                for (key, value) in change.as_object().unwrap() {
                    input[key] = value.clone();
                }
                let parsed = crate::parsers::zeek(&input.to_string(), "conn");
                if let Ok(row) = parsed {
                    let events = std::slice::from_ref(&row);
                    assert_eq!(
                        compatible(&serde_json::to_value(events)?),
                        expected,
                        "{change}"
                    );
                    assert_eq!(aggregate(events).is_ok(), expected, "{change}");
                } else {
                    assert!(!expected, "Parser rejected {change}");
                }
            }
        }
        // Bypass ingestion to check the same caps on already persisted events.
        let row = sample()?.remove(0);
        for (name, value) in [
            ("packets", 100_000_000_001_u64),
            ("reply_packets", 100_000_000_001),
            ("orig_ip_bytes", 100_000_000_001),
            ("resp_ip_bytes", 100_000_000_001),
            ("duration", 31_536_001),
            ("ts", 253_402_300_800_000),
        ] {
            let mut saved = serde_json::to_value(std::slice::from_ref(&row))?;
            saved[0][name] = value.into();
            assert!(!compatible(&saved), "{name}");
            assert!(
                aggregate(&serde_json::from_value::<Vec<Event>>(saved)?).is_err(),
                "{name}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn unknown_state_disables_preflight_and_rejects_the_whole_session() -> Result<()> {
        let tmp = tempfile::tempdir_in(crate::root().join("src-tauri/target"))?;
        let app = crate::App::open(&tmp.path().join("state.sqlite")).await?;
        let mut rows = sample()?;
        rows[1].state = Some("UNKNOWN".into());
        let id = app
            .ingest("Unknown state".into(), "Imported", rows, 0)
            .await?;
        crate::offline::select(&app, Some("random_forest".into())).await?;
        let snapshot = app.snapshot(Some(id.clone())).await?;
        assert_eq!(snapshot["offline"]["compatible"], false);
        let err = crate::offline::score(&app, &id).await.unwrap_err();
        assert!(err.to_string().contains("Unsupported conn_state"), "{err}");
        app.pool.close().await;
        Ok(())
    }

    #[test]
    fn both_models_match_sklearn_holdout() -> Result<()> {
        let dir = dir();
        let forest = crate::forest::load(&dir)?;
        let ae = crate::inference::load_ae(&dir)?;
        let inputs: Inputs =
            serde_json::from_slice(&std::fs::read(dir.join("random_forest.json"))?)?;
        let expected = expected()?;
        assert_eq!(inputs.vectors.len(), expected.autoencoder.len());
        assert_eq!(inputs.vectors.len(), expected.random_forest.len());
        for (i, (input, _)) in inputs.vectors.iter().enumerate() {
            agrees(
                forest.score(input)?,
                expected.random_forest[i],
                forest.threshold,
            );
            agrees(ae.score(input)?, expected.autoencoder[i], ae.threshold);
        }
        Ok(())
    }

    #[test]
    fn zeek_rows_reproduce_python_windows_and_both_predictions() -> Result<()> {
        let rows = sample()?;
        assert_eq!(rows.len(), 282);
        let windows = aggregate(&rows)?;
        let reference: Vec<Reference> =
            serde_json::from_str(include_str!("../../tests/fixtures/zeek-ml-expected.json"))?;
        assert_eq!(windows.len(), reference.len());
        for r in &reference {
            let vector = windows[&(r.ts, r.origin.parse()?)];
            for (a, b) in vector.iter().zip(r.input) {
                assert!((a - b).abs() < 1e-9);
            }
        }
        let check_sample = sample_run()?;
        let expected = expected()?;
        let inputs: Inputs =
            serde_json::from_slice(&std::fs::read(dir().join("random_forest.json"))?)?;
        for (model, scores) in [
            ("random_forest", expected.random_forest),
            ("autoencoder", expected.autoencoder),
        ] {
            let predictions = score(&dir(), &rows, model)?;
            assert_eq!(predictions.len(), 3);
            for (r, p) in reference.iter().zip(predictions) {
                assert_eq!(
                    (p.ts, p.origin, p.connections),
                    (r.ts, r.origin.clone(), r.input[0] as u64)
                );
                assert_eq!(p.flagged, p.score >= p.threshold);
                // Sample fixture indexes address the original sample split, not future full runs.
                if check_sample {
                    let (x, _) = &inputs.vectors[r.index];
                    assert!(x.iter().zip(r.input).all(|(a, b)| (a - b).abs() < 1e-9));
                    agrees(p.score, scores[r.index], p.threshold);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn partial_connections_fail_closed_and_packet_or_dns_only_is_incompatible() -> Result<()> {
        let good = sample()?.remove(0);
        let mut packet = good.clone();
        packet.kind = "packet".into();
        let mut dns = packet.clone();
        dns.kind = "dns".into();
        assert!(aggregate(&[packet.clone(), dns]).is_err());
        assert!(aggregate(&[packet, good.clone()]).is_err());
        for name in [
            "orig_ip_bytes",
            "resp_ip_bytes",
            "packets",
            "reply_packets",
            "duration",
            "state",
            "start_seconds",
            "proto",
        ] {
            let mut bad = serde_json::to_value(&good)?;
            bad[name] = if name == "proto" {
                "conn".into()
            } else {
                serde_json::Value::Null
            };
            assert!(
                aggregate(&[good.clone(), serde_json::from_value(bad)?]).is_err(),
                "{name}"
            );
        }
        assert!(score(&dir(), &[good], "untrusted").is_err());
        Ok(())
    }

    #[test]
    fn original_timestamp_beats_millisecond_rounding_and_single_packet_duration_is_zero()
    -> Result<()> {
        let mut row = sample()?.remove(0);
        row.ts = 120_000;
        row.start_seconds = Some(119.9999);
        row.duration = None;
        row.packets = Some(1);
        let rows = aggregate(&[row.clone()])?;
        assert_eq!(rows.keys().next().unwrap().0, 60_000);
        row.duration = Some(0.0002);
        assert_eq!(aggregate(&[row])?.keys().next().unwrap().0, 120_000);
        Ok(())
    }

    #[tokio::test]
    async fn sqlx_preserves_exact_zeek_timestamps_and_sklearn_scores() -> Result<()> {
        let tmp = tempfile::tempdir_in(crate::root().join("src-tauri/target"))?;
        let app = crate::App::open(&tmp.path().join("parity.sqlite")).await?;
        let (rows, size) =
            crate::parsers::load(vec![crate::root().join("tests/fixtures/zeek-ml.jsonl")]).await?;
        let reference = aggregate(&rows)?;
        let id = app
            .ingest("Anonymized IoT-23".into(), "Imported", rows, size)
            .await?;
        let mut tx = app.pool.begin().await?;
        let stored = crate::database::events(&mut tx, &id).await?;
        tx.commit().await?;
        assert_eq!(aggregate(&stored)?, reference);
        let check_sample = sample_run()?;
        let expected = expected()?;
        let inputs: Inputs =
            serde_json::from_slice(&std::fs::read(dir().join("random_forest.json"))?)?;
        for (model, targets) in [
            ("random_forest", expected.random_forest),
            ("autoencoder", expected.autoencoder),
        ] {
            let predictions = score(&dir(), &stored, model)?;
            for (i, (row, x)) in predictions.iter().zip(reference.values()).enumerate() {
                if check_sample {
                    assert!(
                        inputs.vectors[i]
                            .0
                            .iter()
                            .zip(x)
                            .all(|(a, b)| (a - b).abs() < 1e-9)
                    );
                    agrees(row.score, targets[i], row.threshold);
                }
            }
        }
        app.pool.close().await;
        Ok(())
    }
    #[tokio::test]
    async fn offline_model_lifecycle_and_stale_version_guard() -> Result<()> {
        use crate::{App, commands, offline};
        use serde_json::{Value, json};
        let temp = tempfile::tempdir_in(crate::root().join("src-tauri/target"))?;
        let path = temp.path().join("offline.sqlite");
        let app = App::open(&path).await?;
        let id = app
            .ingest("IoT-23 test".into(), "Imported", sample()?, 0)
            .await?;
        assert!(offline::score(&app, &id).await.is_err());
        assert!(offline::select(&app, None).await.is_err());
        assert!(
            offline::select(&app, Some("nbaiot_autoencoder".into()))
                .await
                .is_err()
        );
        let fake = temp.path().join("unknown.json");
        std::fs::write(&fake, b"{}")?;
        assert!(offline::import(&app, &fake).await.is_err());
        for model in ["random_forest", "autoencoder"] {
            let notice = offline::import(&app, &dir().join(format!("{model}.json"))).await?;
            assert!(notice.contains(model));
            offline::select(&app, Some(model.into())).await?;
            offline::score(&app, &id).await?;
            // Running the same detector is idempotent for this session and artifact.
            offline::score(&app, &id).await?;
            let snap = app.snapshot(Some(id.clone())).await?;
            let current = &snap["offline"];
            assert_eq!(current["active"], model);
            assert_eq!(current["compatible"], true);
            let predictions = current["predictions"].as_array().unwrap();
            assert_eq!(predictions.len(), 3);
            assert!(predictions.iter().all(|p| p["model"] == model));
            assert_eq!(
                predictions
                    .iter()
                    .map(|p| p["connections"].as_u64().unwrap())
                    .sum::<u64>(),
                282
            );
        }
        app.pool.close().await;
        let app = App::open(&path).await?;
        let snap = app.snapshot(Some(id.clone())).await?;
        assert_eq!(snap["offline"]["active"], "autoencoder");
        assert_eq!(snap["offline"]["previous"], "random_forest");
        assert_eq!(snap["offline"]["predictions"].as_array().unwrap().len(), 3);
        offline::select(&app, None).await?;
        let rolled = app.snapshot(Some(id.clone())).await?;
        assert_eq!(rolled["offline"]["active"], "random_forest");
        assert_eq!(
            rolled["offline"]["predictions"].as_array().unwrap().len(),
            3
        );
        // Emulate the saved selection pointing at an older version without touching project artifacts.
        let stale = "0".repeat(64);
        sqlx::query("INSERT INTO ai_models VALUES('random_forest',?,'{}')")
            .bind(&stale)
            .execute(&app.pool)
            .await?;
        sqlx::query("UPDATE offline_selection SET version=? WHERE slot='active'")
            .bind(&stale)
            .execute(&app.pool)
            .await?;
        assert!(
            offline::score(&app, &id)
                .await
                .unwrap_err()
                .to_string()
                .contains("Revalidate")
        );
        let invalid = app.snapshot(Some(id.clone())).await?;
        assert_eq!(invalid["offline"]["predictions"], json!([]));
        offline::select(&app, Some("autoencoder".into())).await?;
        assert!(offline::select(&app, None).await.is_err());
        let active = app.snapshot(Some(id.clone())).await?;
        assert_eq!(active["offline"]["active"], "autoencoder");
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM offline_scores")
            .fetch_one(&app.pool)
            .await?;
        assert_eq!(count, 6);
        let request: commands::Request = serde_json::from_value(json!({"op":"delete","ids":[id]}))?;
        commands::edit(&app, request).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM offline_scores")
            .fetch_one(&app.pool)
            .await?;
        assert_eq!(count, 0);
        assert_eq!(app.snapshot(None).await?["active"], Value::Null);
        app.pool.close().await;
        Ok(())
    }
}
