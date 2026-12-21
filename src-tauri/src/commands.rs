use crate::{
    App,
    database::{self, audit},
    now, parsers,
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::Value;
use shared_core::Config;
use std::{net::IpAddr, path::Path, sync::Arc};
use tauri::State;
use tokio::io::AsyncWriteExt;

#[derive(Deserialize)]
pub struct Request {
    #[serde(default)]
    id: Option<String>,
    #[serde(flatten)]
    op: Op,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Op {
    Snapshot,
    Import,
    ImportIndicators,
    Delete {
        ids: Vec<String>,
    },
    Rename {
        name: String,
    },
    Reanalyze,
    Device {
        device: String,
        name: String,
        trusted: bool,
        tags: Vec<String>,
    },
    Alert {
        ids: Vec<String>,
        status: String,
        note: Option<String>,
    },
    Settings {
        settings: Value,
    },
    Indicator {
        indicator: Entry,
    },
    RemoveIndicator {
        value: String,
    },
    Interfaces,
    Start {
        interface: String,
    },
    Pause,
    Resume,
    Stop,
    Train,
    CancelTrain,
    Validate,
    Verify,
    Activate {
        model: String,
    },
    Rollback,
    ImportModel,
    Score,
    Export {
        format: String,
        content: String,
    },
}
#[derive(Deserialize)]
struct Entry {
    value: String,
    source: String,
    confidence: f64,
    expires: Option<i64>,
}

fn valid_text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}
fn indicator_key(value: &str) -> Result<String> {
    let s = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let hash = matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|c| c.is_ascii_hexdigit());
    let domain = s.contains('.')
        && s.len() <= 253
        && s.split('.').all(|x| {
            !x.is_empty()
                && x.len() <= 63
                && !x.starts_with('-')
                && !x.ends_with('-')
                && x.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        });
    ensure!(
        domain || hash,
        "Expected IP, domain or MD5/SHA-1/SHA-256 digest"
    );
    Ok(s)
}
fn check_settings(v: &Value) -> Result<()> {
    let map = v.as_object().context("Invalid settings")?;
    ensure!(
        v.to_string().len() <= 16384
            && map
                .keys()
                .all(|s| matches!(s.as_str(), "weights" | "disabled" | "thresholds")),
        "Unknown or oversized settings"
    );
    let config: Config = serde_json::from_value(v.clone())?;
    let rules = shared_core::rules();
    let valid = |s: &String| rules.iter().any(|r| r.id == *s);
    ensure!(
        config.weights.iter().all(|w| (0.0..=1.0).contains(w))
            && config.weights.iter().sum::<f64>() > 0.0,
        "Weights must be in [0,1] with a positive sum"
    );
    ensure!(
        config.disabled.iter().all(valid)
            && config.thresholds.iter().all(|(k, v)| valid(k)
                && *v > 0.0
                && *v <= 1e12
                && (*v <= 1.0 || !matches!(k.as_str(), "IOT-010" | "IOT-017"))),
        "Invalid rule or threshold"
    );
    Ok(())
}
async fn insert_indicator(tx: &mut database::Tx<'_>, i: Entry) -> Result<()> {
    ensure!(
        valid_text(&i.source, 100)
            && (0.0..=1.0).contains(&i.confidence)
            && i.expires.is_none_or(|x| x > now() && x <= 253402300799999),
        "Invalid source, confidence or expiry"
    );
    sqlx::query("INSERT OR REPLACE INTO threat_indicators VALUES(?,?,?,?,?)")
        .bind(indicator_key(&i.value)?)
        .bind(i.source)
        .bind(i.confidence)
        .bind(i.expires)
        .bind(now())
        .execute(&mut **tx)
        .await?;
    Ok(())
}
pub async fn import_indicators(app: &App, path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file()
            && !meta.is_symlink()
            && meta.len() <= 2 * 1024 * 1024
            && path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("csv")),
        "Select a local indicator CSV up to 2 MiB"
    );
    let bytes = tokio::fs::read(path).await?;
    let mut csv = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .from_reader(&bytes[..]);
    ensure!(
        csv.headers()?
            .iter()
            .eq(["value", "source", "confidence", "expires"]),
        "Expected value,source,confidence,expires"
    );
    let _guard = app.writer.lock().await;
    let mut tx = app.pool.begin().await?;
    let mut count = 0;
    for row in csv.deserialize::<Entry>() {
        count += 1;
        ensure!(count <= 5000, "Limit 5,000 indicators per CSV");
        insert_indicator(&mut tx, row?)
            .await
            .with_context(|| format!("IOC record {count}"))?;
    }
    ensure!(count > 0, "CSV has no indicators");
    audit(&mut tx, "import_indicators").await?;
    tx.commit().await?;
    Ok(())
}
pub async fn edit(app: &App, r: Request) -> Result<Option<String>> {
    let _guard = app.writer.lock().await;
    let mut tx = app.pool.begin().await?;
    let mut target = r.id;
    let id = target.as_deref().unwrap_or("");
    let mut recompute = false;
    let action = match r.op {
        Op::Delete { ids } => {
            ensure!(
                !ids.is_empty() && ids.len() <= 1000,
                "Select 1–1000 sessions"
            );
            let live = app.sensor.lock().await.live_id.clone();
            for key in &ids {
                ensure!(
                    live.as_ref() != Some(key),
                    "Stop capture before deleting this session"
                );
                let done = sqlx::query("DELETE FROM monitoring_sessions WHERE id=?")
                    .bind(key)
                    .execute(&mut *tx)
                    .await?;
                ensure!(done.rows_affected() == 1, "Session no longer exists");
            }
            if ids.iter().any(|x| x == id) {
                target = None;
            }
            "delete"
        }
        Op::Rename { name } => {
            ensure!(valid_text(&name, 160), "Invalid session name");
            let done = sqlx::query("UPDATE monitoring_sessions SET name=? WHERE id=?")
                .bind(name.trim())
                .bind(id)
                .execute(&mut *tx)
                .await?;
            ensure!(done.rows_affected() == 1, "Unknown session");
            "rename"
        }
        Op::Reanalyze => {
            recompute = true;
            "reanalyze"
        }
        Op::Device {
            device,
            name,
            trusted,
            tags,
        } => {
            ensure!(
                valid_text(&name, 120)
                    && tags.len() <= 24
                    && tags.iter().all(|x| valid_text(x, 48)),
                "Invalid device name or tags"
            );
            let done=sqlx::query("INSERT OR REPLACE INTO device_profiles(session,device,name,trusted,tags) SELECT session,id,?,?,? FROM devices WHERE session=? AND id=?")
                .bind(name.trim()).bind(trusted).bind(serde_json::to_string(&tags)?).bind(id).bind(device).execute(&mut *tx).await?;
            ensure!(done.rows_affected() == 1, "Unknown device");
            recompute = true;
            "edit_device"
        }
        Op::Alert { ids, status, note } => {
            ensure!(
                matches!(
                    status.as_str(),
                    "New" | "Investigating" | "Acknowledged" | "Resolved" | "False Positive"
                ),
                "Unknown alert status"
            );
            ensure!(
                !ids.is_empty()
                    && ids.len() <= 4000
                    && note
                        .as_ref()
                        .is_none_or(|s| s.chars().count() <= 1000 && !s.contains('\0')),
                "Invalid alert edit"
            );
            for key in ids {
                let done=sqlx::query("INSERT INTO alert_notes SELECT session,id,?,coalesce(?,'') FROM alerts WHERE session=? AND id=? ON CONFLICT(session,alert) DO UPDATE SET status=excluded.status,note=coalesce(?,note)")
                    .bind(&status).bind(&note).bind(id).bind(key).bind(&note).execute(&mut *tx).await?;
                ensure!(done.rows_affected() == 1, "Alert not found");
            }
            "triage"
        }
        Op::Settings { settings } => {
            check_settings(&settings)?;
            sqlx::query("UPDATE app_settings SET data=? WHERE id=1")
                .bind(settings.to_string())
                .execute(&mut *tx)
                .await?;
            "settings"
        }
        Op::Indicator { indicator: i } => {
            insert_indicator(&mut tx, i).await?;
            "add_indicator"
        }
        Op::RemoveIndicator { value } => {
            sqlx::query("DELETE FROM threat_indicators WHERE value=?")
                .bind(indicator_key(&value)?)
                .execute(&mut *tx)
                .await?;
            "remove_indicator"
        }
        _ => bail!("Invalid edit"),
    };
    if recompute {
        let key = target.as_deref().context("Select a session")?;
        let rows = database::events(&mut tx, key).await?;
        database::derive(&mut tx, key, rows).await?;
    }
    audit(&mut tx, action).await?;
    tx.commit().await?;
    Ok(target)
}

pub fn report(format: &str, content: &str) -> Result<Vec<u8>> {
    ensure!(
        !content.is_empty() && content.len() <= 32 * 1024 * 1024,
        "Report missing or above 32 MiB"
    );
    match format {
        "json" => {
            let _: Value = serde_json::from_str(content)?;
            Ok(content.as_bytes().to_vec())
        }
        "csv" => {
            let mut input = csv::ReaderBuilder::new()
                .has_headers(false)
                .from_reader(content.trim_start_matches('\u{feff}').as_bytes());
            let mut out = csv::Writer::from_writer(Vec::new());
            for row in input.records() {
                out.write_record(row?.iter().map(|s| {
                    if s.trim_start().starts_with(['=', '+', '-', '@'])
                        || s.starts_with(['\t', '\r', '\n'])
                    {
                        format!("'{s}")
                    } else {
                        s.to_string()
                    }
                }))?;
            }
            let mut bytes = vec![0xef, 0xbb, 0xbf];
            bytes.extend(out.into_inner()?);
            Ok(bytes)
        }
        "pdf" => {
            let pdf = STANDARD.decode(content)?;
            ensure!(
                pdf.starts_with(b"%PDF-") && pdf.windows(5).rev().take(1024).any(|s| s == b"%%EOF"),
                "Invalid PDF"
            );
            Ok(pdf)
        }
        _ => bail!("Unsupported export format"),
    }
}
pub async fn write_new(path: &Path, format: &str, bytes: &[u8]) -> Result<()> {
    ensure!(
        path.is_absolute()
            && path
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case(format))
            && !path
                .components()
                .any(|x| matches!(x, std::path::Component::ParentDir)),
        "Unexpected file extension or path"
    );
    let mut f = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .context("Choose a new file name. Existing reports are preserved")?;
    f.write_all(bytes).await?;
    f.sync_all().await?;
    Ok(())
}
async fn dispatch(app: Arc<App>, r: Request) -> Result<Value> {
    let mut id = r.id.clone();
    if let Some(s) = &id {
        uuid::Uuid::parse_str(s).context("Invalid session ID")?;
    }
    match r.op {
        Op::Snapshot => {}
        Op::ImportIndicators => {
            let file = rfd::AsyncFileDialog::new()
                .set_title("Local threat indicators")
                .add_filter("Indicators", &["csv"])
                .pick_file()
                .await
                .context("Import cancelled")?;
            import_indicators(&app, file.path()).await?;
        }
        Op::Activate { model } => crate::offline::select(&app, Some(model)).await?,
        Op::Rollback => crate::offline::select(&app, None).await?,
        Op::Score => {
            crate::offline::score(&app, id.as_deref().context("Select a Zeek session")?).await?
        }
        Op::ImportModel => {
            let file = rfd::AsyncFileDialog::new()
                .set_title("Verify approved numeric model")
                .add_filter("IoTGuard model", &["json"])
                .pick_file()
                .await
                .context("Import cancelled")?;
            let notice = crate::offline::import(&app, file.path()).await?;
            app.sensor.lock().await.validation = notice;
        }
        Op::Import => {
            let picks = rfd::AsyncFileDialog::new()
                .set_title("Import network observations")
                .add_filter(
                    "Capture, Zeek or CSV",
                    &["pcap", "pcapng", "json", "log", "jsonl", "ndjson", "csv"],
                )
                .pick_files()
                .await
                .context("Import cancelled")?;
            let name = if picks.len() == 1 {
                picks[0].file_name()
            } else {
                format!("{} files · {}", picks.len(), picks[0].file_name())
            };
            let (rows, size) =
                parsers::load(picks.iter().map(|h| h.path().to_owned()).collect()).await?;
            id = Some(app.ingest(name, "Imported", rows, size).await?);
        }
        Op::Interfaces => crate::capture::interfaces(&app).await?,
        Op::Start { interface } => {
            crate::capture::start(app.clone(), interface).await?;
            id = None;
        }
        Op::Pause => crate::capture::control(&app, "pause").await?,
        Op::Resume => crate::capture::control(&app, "resume").await?,
        Op::Stop => crate::capture::control(&app, "stop").await?,
        Op::Train => crate::inference::launch(app.clone(), false).await?,
        Op::Verify => crate::inference::launch(app.clone(), true).await?,
        Op::CancelTrain => app
            .job
            .lock()
            .await
            .as_ref()
            .context("No active job")?
            .cancel(),
        Op::Validate => {
            let answer = tokio::task::spawn_blocking(crate::inference::validate).await?;
            let mut sensor = app.sensor.lock().await;
            sensor.validation = match answer {
                Ok(s) => s,
                Err(e) => format!("Validation failed · {e}"),
            };
        }
        Op::Export { format, content } => {
            let bytes = report(&format, &content)?;
            let handle = rfd::AsyncFileDialog::new()
                .set_title("Save a new report")
                .set_file_name(format!("IoTGuard-{}.{}", now(), format))
                .add_filter("Report", &[&format])
                .save_file()
                .await
                .context("Export cancelled")?;
            write_new(handle.path(), &format, &bytes).await?;
            let mut tx = app.pool.begin().await?;
            sqlx::query("INSERT INTO reports(session,format,size,created) VALUES(?,?,?,?)")
                .bind(&id)
                .bind(format)
                .bind(bytes.len() as i64)
                .bind(now())
                .execute(&mut *tx)
                .await?;
            audit(&mut tx, "export").await?;
            tx.commit().await?;
        }
        _ => id = edit(&app, r).await?,
    }
    if let Some(key) = app.sensor.lock().await.live_id.clone() {
        id = Some(key);
    }
    app.snapshot(id).await
}
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct UiError(String);
impl serde::Serialize for UiError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}
#[tauri::command]
pub async fn workspace(state: State<'_, Arc<App>>, request: Request) -> Result<Value, UiError> {
    dispatch(state.inner().clone(), request)
        .await
        .map_err(|e| UiError(format!("{e:#}")))
}
