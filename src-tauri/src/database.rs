use crate::{App, now, parsers::MAX_EVENTS};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use shared_core::{Config, Event};
use sqlx::{
    Sqlite, SqlitePool, Transaction,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{path::Path, time::Duration};

pub type Tx<'a> = Transaction<'a, Sqlite>;
pub async fn open(path: &Path) -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(15))
        .pragma("secure_delete", "ON")
        .pragma("journal_size_limit", "16777216");
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await?;
    sqlx::migrate!().run(&pool).await?;
    sqlx::query(
        "UPDATE ai_training_runs SET status='Interrupted',finished=? WHERE finished IS NULL",
    )
    .bind(now())
    .execute(&pool)
    .await?;
    sqlx::query("INSERT INTO detection_rules SELECT value->>'id',value FROM json_each(?) WHERE true ON CONFLICT(id) DO UPDATE SET definition=excluded.definition")
        .bind(serde_json::to_string(&shared_core::rules())?).execute(&pool).await?;
    Ok(pool)
}

async fn list(tx: &mut Tx<'_>, sql: &str, id: &str) -> Result<Value> {
    let s: String = sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
    Ok(serde_json::from_str(&s)?)
}
async fn settings(tx: &mut Tx<'_>) -> Result<Value> {
    let s: String = sqlx::query_scalar("SELECT data FROM app_settings WHERE id=1")
        .fetch_one(&mut **tx)
        .await?;
    Ok(serde_json::from_str(&s)?)
}
pub async fn audit(tx: &mut Tx<'_>, action: &str) -> Result<()> {
    sqlx::query("INSERT INTO audit_logs(action) VALUES(?)")
        .bind(action)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
pub async fn events(tx: &mut Tx<'_>, id: &str) -> Result<Vec<Event>> {
    let data: String = sqlx::query_scalar(
        "SELECT json_group_array(json(event) ORDER BY seq) FROM network_flows WHERE session=?",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(serde_json::from_str(&data)?)
}

pub async fn derive(tx: &mut Tx<'_>, id: &str, rows: Vec<Event>) -> Result<()> {
    ensure!(
        !rows.is_empty() && rows.len() <= MAX_EVENTS,
        "Empty or oversized session"
    );
    let mut config: Config = serde_json::from_value(settings(tx).await?)?;
    config.trusted =
        sqlx::query_scalar("SELECT device FROM device_profiles WHERE session=? AND trusted=1")
            .bind(id)
            .fetch_all(&mut **tx)
            .await?;
    let data:String=sqlx::query_scalar("SELECT json_group_array(json_object('value',value,'confidence',confidence,'source',source)) FROM threat_indicators WHERE expires IS NULL OR expires>?").bind(now()).fetch_one(&mut **tx).await?;
    config.indicators = serde_json::from_str(&data)?;
    let packets: u64 = rows
        .iter()
        .map(|r| r.packets.unwrap_or(0) + r.reply_packets.unwrap_or(0))
        .sum();
    let bytes: u64 = rows
        .iter()
        .map(|r| r.bytes + r.reply_bytes.unwrap_or(0))
        .sum();
    let known_bytes = rows
        .iter()
        .any(|e| !e.bytes_missing || e.reply_bytes.is_some());
    let known_packets = rows
        .iter()
        .any(|e| e.packets.is_some() || e.reply_packets.is_some());
    let start = rows.iter().map(|e| e.ts).min().context("Empty session")?;
    let end = rows.iter().map(|e| e.ts).max().context("Empty session")?;
    let result = tokio::task::spawn_blocking(move || shared_core::analyze(&rows, &config)).await?;
    sqlx::query("DELETE FROM devices WHERE session=?")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("INSERT INTO devices SELECT ?,value->>'id',value FROM json_each(?)")
        .bind(id)
        .bind(serde_json::to_string(&result.devices)?)
        .execute(&mut **tx)
        .await?;
    for sql in [
        "INSERT OR IGNORE INTO device_addresses SELECT d.session,d.id,j.value FROM devices d,json_each(d.data,'$.ips') j WHERE d.session=?",
        "INSERT INTO behavior_baselines SELECT session,id,data->'profile' FROM devices WHERE session=?",
        "INSERT INTO risk_history SELECT session,id,data->>'last',data->'risk_detail' FROM devices WHERE session=?",
    ] {
        sqlx::query(sql).bind(id).execute(&mut **tx).await?;
    }
    for chunk in result.windows.chunks(512) {
        sqlx::query("INSERT INTO feature_windows SELECT ?,value->>'device',value->>'start',value->>'seconds',value FROM json_each(?)")
            .bind(id).bind(serde_json::to_string(chunk)?).execute(&mut **tx).await?;
    }
    sqlx::query("INSERT INTO alerts SELECT ?,value->>'id',value->>'device',value->>'rule',value FROM json_each(?)")
        .bind(id).bind(serde_json::to_string(&result.alerts)?).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO alert_evidence SELECT session,id,data->>'event_index',data->>'evidence' FROM alerts WHERE session=?")
        .bind(id).execute(&mut **tx).await?;
    sqlx::query("UPDATE monitoring_sessions SET start=?,end=?,devices=?,alerts=?,packets=?,bytes=?,windows_omitted=?,alerts_omitted=? WHERE id=?")
        .bind(start).bind(end).bind(result.devices.len() as i64).bind(result.alerts.len() as i64).bind(known_packets.then_some(packets as i64)).bind(known_bytes.then_some(bytes as i64))
        .bind(result.windows_omitted as i64).bind(result.alerts_omitted as i64).bind(id).execute(&mut **tx).await?;
    Ok(())
}

impl App {
    pub async fn ingest(
        &self,
        name: String,
        source: &str,
        rows: Vec<Event>,
        size: u64,
    ) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        self.append(&id, &name, source, rows, size).await?;
        Ok(id)
    }
    pub async fn append(
        &self,
        id: &str,
        name: &str,
        source: &str,
        mut rows: Vec<Event>,
        size: u64,
    ) -> Result<()> {
        ensure!(
            !rows.is_empty() && rows.len() <= MAX_EVENTS,
            "Invalid observation count"
        );
        for row in &mut rows {
            crate::parsers::validate(row)?;
        }
        rows.sort_by_key(|e| e.ts);
        let _guard = self.writer.lock().await;
        let mut tx = self.pool.begin().await?;
        if source == "Remote" && name.is_empty() {
            let present: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM monitoring_sessions WHERE id=? AND source='Remote')",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            ensure!(present, "Remote session was removed");
        }
        sqlx::query("INSERT INTO monitoring_sessions(id,name,source,start,end,size) VALUES(?,?,?,0,0,?) ON CONFLICT(id) DO UPDATE SET size=size+excluded.size")
            .bind(id).bind(name).bind(source).bind(size as i64).execute(&mut *tx).await?;
        let existing: i64 =
            sqlx::query_scalar("SELECT count(*) FROM network_flows WHERE session=?")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        ensure!(
            existing as usize + rows.len() <= MAX_EVENTS,
            "Session limit reached (25,000 observations). Start a new session."
        );
        if source == "Imported" {
            sqlx::query("INSERT INTO capture_files VALUES(?,?,?)")
                .bind(id)
                .bind(name)
                .bind(size as i64)
                .execute(&mut *tx)
                .await?;
        }
        for (index, chunk) in rows.chunks(512).enumerate() {
            sqlx::query("INSERT INTO network_flows(session,seq,event) SELECT ?,?+key,value FROM json_each(?)")
                .bind(id).bind(existing+(index*512) as i64).bind(serde_json::to_string(chunk)?).execute(&mut *tx).await?;
        }
        sqlx::query("INSERT INTO dns_queries SELECT session,seq,event->>'domain' FROM network_flows WHERE session=? AND seq>=? AND event->>'domain' IS NOT NULL AND (event->>'kind'='dns' OR event->>'qtype' IS NOT NULL)")
            .bind(id).bind(existing).execute(&mut *tx).await?;
        if existing > 0 {
            rows = events(&mut tx, id).await?;
        }
        derive(&mut tx, id, rows).await?;
        if existing == 0 {
            audit(&mut tx, "ingest").await?;
        }
        tx.commit().await?;
        Ok(())
    }
    pub async fn snapshot(&self, requested: Option<String>) -> Result<Value> {
        let mut tx = self.pool.begin().await?;
        let sessions=list(&mut tx,"SELECT json_group_array(json_object('id',id,'name',name,'source',source,'start',start,'end',end,'size',size,'devices',devices,'packets',packets,'alerts',alerts,'bytes',bytes) ORDER BY created DESC) FROM monitoring_sessions WHERE ?=''","").await?;
        // A newly started capture has no row until its first batch commits.
        // Never substitute an older import while that explicit ID is pending.
        let active = requested
            .or_else(|| sessions[0]["id"].as_str().map(str::to_owned))
            .filter(|s| {
                sessions
                    .as_array()
                    .is_some_and(|all| all.iter().any(|x| x["id"] == *s))
            });
        let id = active.as_deref().unwrap_or("");
        let mut out = json!({"active":active,"sessions":sessions});
        out["settings"] = settings(&mut tx).await?;
        let config: Config = serde_json::from_value(out["settings"].clone())?;
        out["rules"] = serde_json::to_value(shared_core::configured_rules(&config))?;
        out["indicators"]=list(&mut tx,"SELECT json_group_array(json_object('value',value,'confidence',confidence,'source',source,'expires',expires,'updated',updated) ORDER BY updated DESC) FROM threat_indicators WHERE ?=''","").await?;
        out["events"] = list(
            &mut tx,
            "SELECT json_group_array(json(event) ORDER BY seq) FROM network_flows WHERE session=?",
            id,
        )
        .await?;
        out["devices"]=list(&mut tx,"SELECT json_group_array(json_set(d.data,'$.name',coalesce(p.name,d.data->>'name'),'$.trusted',json(CASE WHEN p.trusted THEN 'true' ELSE 'false' END),'$.tags',json(coalesce(p.tags,'[]'))) ORDER BY d.data->>'risk' DESC) FROM devices d LEFT JOIN device_profiles p ON p.session=d.session AND p.device=d.id WHERE d.session=?",id).await?;
        out["windows"]=list(&mut tx,"SELECT json_group_array(json(data) ORDER BY start,seconds) FROM feature_windows WHERE session=?",id).await?;
        // Never turn an unavailable measurement into a zero at the UI boundary.
        let mut visibility = std::collections::HashMap::<String, [bool; 2]>::new();
        for window in out["windows"]
            .as_array_mut()
            .context("Invalid feature windows")?
        {
            let flags = visibility
                .entry(
                    window["device"]
                        .as_str()
                        .context("Window owner")?
                        .to_owned(),
                )
                .or_default();
            for (idx, key) in ["sent", "received"].iter().enumerate() {
                if window["missing"].get("traffic").is_some()
                    || window["missing"].get(*key).is_some()
                {
                    window[*key] = Value::Null;
                } else {
                    flags[idx] = true;
                }
            }
        }
        for d in out["devices"].as_array_mut().context("Invalid inventory")? {
            // Older sessions lack per-device flags. Only those sessions need
            // the fallback derived from materialized feature windows.
            let flags = visibility.get(d["id"].as_str().context("Device ID")?);
            for (idx, (key, field)) in
                [("sent", "sent_observed"), ("received", "received_observed")]
                    .into_iter()
                    .enumerate()
            {
                let observed = d[field]
                    .as_bool()
                    .unwrap_or_else(|| flags.is_some_and(|v| v[idx]));
                if !observed && d[key] == 0 {
                    d[key] = Value::Null;
                }
            }
        }
        out["alerts"]=list(&mut tx,"SELECT json_group_array(json_set(a.data,'$.status',coalesce(n.status,'New'),'$.note',coalesce(n.note,'')) ORDER BY a.data->>'ts' DESC) FROM alerts a LEFT JOIN alert_notes n ON a.session=n.session AND a.id=n.alert WHERE a.session=?",id).await?;
        let (w, a): (i64, i64) = sqlx::query_as(
            "SELECT windows_omitted,alerts_omitted FROM monitoring_sessions WHERE id=?",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or_default();
        out["windows_omitted"] = w.into();
        out["alerts_omitted"] = a.into();
        out["offline"] = crate::offline::read(&mut tx, id, &out["events"]).await?;
        out["history"]=list(&mut tx,"SELECT json_group_array(json_object('job',job,'started',started,'status',status) ORDER BY started DESC) FROM (SELECT * FROM ai_training_runs ORDER BY started DESC LIMIT 40) WHERE ?=''","").await?;
        tx.commit().await?;
        out["sensor"] = serde_json::to_value(&*self.sensor.lock().await)?;
        out["datasets"] = crate::inference::availability();
        out["models"] = match crate::inference::models().await {
            Ok(models) => models,
            Err(_) => {
                out["sensor"]["validation"] = "Model registry unavailable or malformed".into();
                json!([])
            }
        };
        Ok(out)
    }
}
