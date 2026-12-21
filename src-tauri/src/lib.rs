#![forbid(unsafe_code)]
mod capture;
mod commands;
mod database;
mod forest;
mod inference;
mod offline;
mod parsers;
mod remote;
mod scoring;
#[cfg(test)]
mod tests;
use anyhow::Result;
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tauri::Manager;
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[derive(Serialize, Default)]
struct Sensor {
    state: String,
    interfaces: Vec<String>,
    running: bool,
    paused: bool,
    interface: Option<String>,
    error: Option<String>,
    training: String,
    job_progress: String,
    validation: String,
    remote: String,
    remote_configured: bool,
    #[serde(skip)]
    live_id: Option<String>,
    #[serde(skip)]
    control: Option<watch::Sender<capture::Control>>,
}
struct App {
    pool: sqlx::SqlitePool,
    sensor: Mutex<Sensor>,
    writer: Mutex<()>,
    job: Mutex<Option<CancellationToken>>,
}
impl App {
    async fn open(db: &Path) -> Result<Arc<Self>> {
        let pool = database::open(db).await?;
        Ok(Arc::new(Self {
            pool,
            writer: Mutex::new(()),
            job: Mutex::new(None),
            sensor: Mutex::new(Sensor {
                state: "Disconnected".into(),
                remote: "Disconnected".into(),
                remote_configured: std::env::var_os("IOTGUARD_SENSOR_BIND").is_some(),
                training: "Idle".into(),
                ..Default::default()
            }),
        }))
    }
}
pub fn run() {
    tracing_subscriber::fmt()
        .with_target(false)
        .with_max_level(tracing::Level::WARN)
        .init();
    tauri::Builder::default()
        .setup(|app| {
            let dir = root().join(".data");
            std::fs::create_dir_all(&dir)?;
            let lock = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(dir.join("workspace.lock"))?;
            lock.try_lock()?;
            app.manage(lock);
            let state = tauri::async_runtime::block_on(App::open(&dir.join("iotguard.sqlite")))?;
            app.manage(state.clone());
            tauri::async_runtime::spawn(async move {
                if remote::listen(state).await.is_err() {
                    tracing::warn!("Sensor listener unavailable. Check local TLS configuration.");
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![commands::workspace])
        .run(tauri::generate_context!())
        .expect("IoTGuard could not start");
}
