use super::*;
use commands::{Request, edit};
use serde_json::{Value, json};
use std::time::Instant;
fn fixture(s: &str) -> PathBuf {
    root().join("tests/fixtures").join(s)
}
#[tokio::test]
async fn transactional_local_indicators() -> Result<()> {
    let tmp = scratch();
    let app = App::open(&tmp.path().join("indicators.sqlite")).await?;
    let path = tmp.path().join("list.csv");
    let good = "value,source,confidence,expires\nmotion.test,Lab,0.9,\n192.0.2.53,Lab,0.85,\n";
    std::fs::write(&path, format!("{good}invalid,Lab,2,\n"))?;
    assert!(commands::import_indicators(&app, &path).await.is_err());
    assert_eq!(app.snapshot(None).await?["indicators"], json!([]));
    std::fs::write(&path, good)?;
    commands::import_indicators(&app, &path).await?;
    assert_eq!(
        app.snapshot(None).await?["indicators"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    app.pool.close().await;
    Ok(())
}
fn request(v: Value) -> Request {
    serde_json::from_value(v).unwrap()
}
fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(root().join("src-tauri/target")).unwrap()
}

#[tokio::test]
async fn desktop_investigation_restart_and_cascade() -> Result<()> {
    let tmp = scratch();
    let path = tmp.path().join("analysis.sqlite");
    let app = App::open(&path).await?;
    let empty = app.snapshot(None).await?;
    assert_eq!(empty["active"], Value::Null);
    assert_eq!(empty["sensor"]["remote"], "Disconnected");
    assert_eq!(
        empty["sensor"]["remote_configured"],
        std::env::var_os("IOTGUARD_SENSOR_BIND").is_some()
    );
    assert_eq!(empty["rules"].as_array().unwrap().len(), 20);
    let input = fixture("resolver-lab.pcap");
    let (rows, size) = parsers::load(vec![input.clone()]).await?;
    assert_eq!(rows.len(), 480);
    assert_eq!(rows[1].rcode.as_deref(), Some("NXDOMAIN"));
    assert_eq!(rows[3].answers, ["203.0.113.4"]);
    let id = app
        .ingest("Resolver test".into(), "Imported", rows, size)
        .await?;
    let snap = app.snapshot(None).await?;
    let pending = app.snapshot(Some(uuid::Uuid::new_v4().to_string())).await?;
    assert!(pending["active"].is_null());
    assert_eq!(pending["events"], json!([]));
    assert_eq!(pending["sessions"][0]["id"], id);
    let labels: Value = serde_json::from_slice(&std::fs::read(fixture("labels.json"))?)?;
    let label = &labels["resolver-lab.pcap"];
    assert_eq!(snap["sessions"][0]["devices"], label["expected_devices"]);
    assert_eq!(snap["sessions"][0]["packets"], label["expected_packets"]);
    assert_eq!(snap["sessions"][0]["bytes"], 36160);
    let windows = snap["windows"].as_array().unwrap();
    for period in [10, 60, 300, 3600, 86400] {
        assert!(windows.iter().any(|w| w["seconds"] == period));
    }
    let alerts = snap["alerts"].as_array().unwrap();
    let a = alerts.iter().find(|a| a["rule"] == "IOT-017").unwrap();
    assert_eq!(a["ip"], label["dns_failure_device"]);
    assert!(a["evidence"].as_str().unwrap().contains("NXDOMAIN"));
    assert_eq!(a["count"], 4);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_evidence")
        .fetch_one(&app.pool)
        .await?;
    assert_eq!(n as usize, alerts.len());
    let key = a["id"].clone();
    for req in [
        json!({"op":"alert","id":id,"ids":[key],"status":"Investigating","note":"Xác minh thiết bị"}),
        json!({"op":"device","id":id,"device":a["device"],"name":"Cảm biến","trusted":true,"tags":["lab"]}),
        json!({"op":"rename","id":id,"name":"Phiên thử nghiệm"}),
        json!({"op":"indicator","id":id,"indicator":{"value":"motion.test","source":"test","confidence":0.95,"expires":null}}),
        json!({"op":"settings","settings":{"weights":[0.7,0.0,0.3],"disabled":["IOT-012"]}}),
        json!({"op":"reanalyze","id":id}),
    ] {
        edit(&app, request(req)).await?;
    }
    app.pool.close().await;
    let app = App::open(&path).await?;
    let next = app.snapshot(Some(id.clone())).await?;
    assert_eq!(next["sessions"][0]["name"], "Phiên thử nghiệm");
    let alerts = next["alerts"].as_array().unwrap();
    assert!(alerts.iter().any(|a| a["id"] == key
        && a["note"] == "Xác minh thiết bị"
        && a["status"] == "Investigating"));
    assert!(alerts.iter().any(|a| a["rule"] == "IOT-010"));
    assert!(!alerts.iter().any(|a| a["rule"] == "IOT-012"));
    assert!(
        next["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"] == "Cảm biến" && d["trusted"] == true)
    );
    let out = tmp.path().join("report.json");
    let data = commands::report("json", &next.to_string())?;
    commands::write_new(&out, "json", &data).await?;
    assert!(commands::write_new(&out, "json", &data).await.is_err());
    assert_eq!(std::fs::read(out)?, data);
    assert!(
        edit(&app, request(json!({"op":"delete","ids":[id,"missing"]})))
            .await
            .is_err()
    );
    assert_eq!(app.snapshot(None).await?["active"], id);
    edit(&app, request(json!({"op":"delete","ids":[id]}))).await?;
    for table in [
        "monitoring_sessions",
        "capture_files",
        "devices",
        "device_profiles",
        "device_addresses",
        "network_flows",
        "alerts",
        "alert_notes",
        "alert_evidence",
        "dns_queries",
        "feature_windows",
        "behavior_baselines",
        "risk_history",
    ] {
        let sql = format!("SELECT count(*) FROM {table}");
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&sql)
                .fetch_one(&app.pool)
                .await?,
            0,
            "{table}"
        );
    }
    assert!(input.exists());
    assert_eq!(app.snapshot(None).await?["sessions"], json!([]));
    app.pool.close().await;
    Ok(())
}

#[tokio::test]
async fn late_remote_records_keep_device_and_same_window_annotations() -> Result<()> {
    let tmp = scratch();
    let app = App::open(&tmp.path().join("late.sqlite")).await?;
    let observation = |ts: i64, ip: &str| shared_core::Event {
        ts,
        src: ip.into(),
        dst: "203.0.113.18".into(),
        proto: "tcp".into(),
        kind: "conn".into(),
        bytes: 20,
        ..Default::default()
    };
    let id = app
        .ingest(
            "Late flow".into(),
            "Remote",
            vec![observation(12000, "10.0.0.5")],
            20,
        )
        .await?;
    let original = app.snapshot(Some(id.clone())).await?;
    let device = original["devices"][0]["id"].clone();
    let alert = original["alerts"][0]["id"].clone();
    edit(&app, request(json!({"op":"device","id":id,"device":device,"name":"Entry sensor","tags":["door"],"trusted":false}))).await?;
    edit(&app, request(json!({"op":"alert","id":id,"ids":[alert],"status":"Investigating","note":"Check assignment"}))).await?;
    app.append(
        &id,
        "",
        "Remote",
        vec![observation(1000, "10.0.0.9"), observation(3000, "10.0.0.5")],
        40,
    )
    .await?;
    let next = app.snapshot(Some(id)).await?;
    assert!(
        next["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == device
                && row["name"] == "Entry sensor"
                && row["first"] == 3000)
    );
    assert!(
        next["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == alert
                && row["device"] == device
                && row["note"] == "Check assignment")
    );
    app.pool.close().await;
    Ok(())
}

#[tokio::test]
async fn matching_capture_formats() -> Result<()> {
    let (a, _) = parsers::load(vec![fixture("resolver-lab.pcap")]).await?;
    let (b, _) = parsers::load(vec![fixture("resolver-lab.pcapng")]).await?;
    assert_eq!(serde_json::to_vec(&a)?, serde_json::to_vec(&b)?);
    Ok(())
}
#[tokio::test]
async fn zeek_and_csv_do_not_duplicate_counters() -> Result<()> {
    let logs = [
        "conn", "dns", "ssl", "http", "files", "notice", "dhcp", "weird",
    ]
    .map(|s| fixture(&format!("{s}.log")));
    let (rows, size) = parsers::load(logs.to_vec()).await?;
    assert_eq!(rows.len(), 8);
    assert_eq!(rows.iter().filter(|e| e.bytes_missing).count(), 7);
    let tmp = scratch();
    let app = App::open(&tmp.path().join("batch.sqlite")).await?;
    app.ingest("Zeek".into(), "Imported", rows, size).await?;
    let snapshot = app.snapshot(None).await?;
    assert_eq!(snapshot["sessions"][0]["bytes"], 203);
    assert_eq!(snapshot["sessions"][0]["packets"], 2);
    let (dns, size) = parsers::load(vec![fixture("dns.log")]).await?;
    let key = app
        .ingest("DNS metadata".into(), "Imported", dns, size)
        .await?;
    let dns = app.snapshot(Some(key.clone())).await?;
    let session = dns["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == key)
        .unwrap();
    assert!(session["packets"].is_null() && session["bytes"].is_null());
    assert!(dns["devices"][0]["sent"].is_null() && dns["windows"][0]["received"].is_null());
    let (csv, _) = parsers::load(vec![fixture("observations.csv")]).await?;
    assert_eq!(csv[0].mac.as_deref(), Some("02:00:00:00:00:15"));
    assert_eq!(csv[0].ts, 1767225600000);
    app.pool.close().await;
    Ok(())
}
#[tokio::test]
async fn malformed_and_oversized_files_are_rejected() -> Result<()> {
    let tmp = scratch();
    for (name, data) in [
        ("bad.pcap", "invalid"),
        ("bad.log", "{}"),
        ("bad.csv", "ts,bytes\n1,3"),
        ("x.exe", "foo"),
        ("bad.pcapng", "\n\r\r\ncorrupt example"),
    ] {
        let file = tmp.path().join(name);
        std::fs::write(&file, data)?;
        assert!(parsers::load(vec![file]).await.is_err());
    }
    let file = tmp.path().join("over.jsonl");
    std::fs::write(&file, vec![b'x'; 65537])?;
    assert!(parsers::load(vec![file]).await.is_err());
    let a = fixture("conn.log");
    for duration in [json!("invalid"), json!(-1), json!(false), json!({})] {
        let row = json!({"ts":2,"id.orig_h":"10.1.1.5","id.resp_h":"203.0.113.1",
            "orig_pkts":1,"resp_pkts":0,"duration":duration});
        assert!(parsers::zeek(&row.to_string(), "conn").is_err());
    }
    assert!(parsers::load(vec![a.clone(), a]).await.is_err());
    assert!(
        parsers::load(vec![PathBuf::from("../conn.log")])
            .await
            .is_err()
    );
    assert!(
        parsers::zeek(
            r#"{"ts":0,"id.orig_h":"::1","id.resp_h":"::1","id.orig_p":65536}"#,
            "conn"
        )
        .is_err()
    );
    Ok(())
}
#[tokio::test]
async fn restricted_commands_and_safe_export() -> Result<()> {
    assert!(serde_json::from_value::<Request>(json!({"op":"shell","cmd":"echo"})).is_err());
    let tmp = scratch();
    let app = App::open(&tmp.path().join("rejected.sqlite")).await?;
    for bad in [
        json!({"weights":[0,0,0]}),
        json!({"weights":[2,0,0]}),
        json!({"disabled":["not-rule"]}),
        json!({"trusted":["fake"]}),
        json!({"thresholds":{"IOT-017":2}}),
    ] {
        assert!(
            edit(&app, request(json!({"op":"settings","settings":bad})))
                .await
                .is_err()
        );
    }
    assert!(
        capture::start(app.clone(), "unlisted".into())
            .await
            .is_err()
    );
    assert!(capture::control(&app, "pause").await.is_err());
    assert!(commands::report("pdf", "SGVsbG8=").is_err());
    assert!(commands::report("exe", "test").is_err());
    let safe = String::from_utf8(commands::report(
        "csv",
        "event,comment\n=1+1, @test\n-abc,+234",
    )?)?;
    for prefix in ["'=1", "' @", "'-abc", "'+234"] {
        assert!(safe.contains(prefix));
    }
    app.pool.close().await;
    Ok(())
}
#[tokio::test]
#[ignore = "Explicit local benchmark only"]
async fn persistence_benchmark() -> Result<()> {
    let tmp = scratch();
    let path = tmp.path().join("bench.sqlite");
    let app = App::open(&path).await?;
    let t = Instant::now();
    let (rows, size) = parsers::load(vec![fixture("resolver-lab.pcap")]).await?;
    let parse = t.elapsed();
    let rows: Vec<_> = rows
        .iter()
        .cycle()
        .take(10000)
        .enumerate()
        .map(|(i, e)| {
            let mut r = e.clone();
            r.ts += ((i / 480) * 240000) as i64;
            r
        })
        .collect();
    let t = Instant::now();
    app.ingest("Benchmark".into(), "Imported", rows, size)
        .await?;
    let ingest = t.elapsed();
    let t = Instant::now();
    let snapshot = app.snapshot(None).await?;
    let encoded = serde_json::to_vec(&snapshot)?;
    let read = t.elapsed();
    app.pool.close().await;
    println!(
        "decode_480={parse:?} ingest_10000={ingest:?} snapshot_json={read:?} snapshot_bytes={} database_bytes={} events_per_sec={:.1}",
        encoded.len(),
        path.metadata()?.len(),
        10000. / ingest.as_secs_f64()
    );
    assert_eq!(snapshot["events"].as_array().unwrap().len(), 10000);
    Ok(())
}
