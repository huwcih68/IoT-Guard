use crate::{App, now, root};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::Path, process::Stdio, sync::Arc};
use tokio_util::sync::CancellationToken;

pub fn availability() -> Value {
    let data = root().join("datasets");
    let raw = data.join("raw");
    let source =
        |name: &str| raw.join(name).is_file() && raw.join(format!("{name}.json")).is_file();
    let unsw =
        source("devices.txt") && (23..=27).all(|day| source(&format!("16-09-{day}.csv.zip")));
    let available = [
        ("IoT-23", "iot23", source("iot23.prefix.gz")),
        ("N-BaIoT", "nbaiot", source("nbaiot.prefix")),
        ("UNSW", "unsw", unsw),
    ];
    json!(available.map(|(name, key, raw)| {
        let processed = ["csv", "json"]
            .iter()
            .all(|ext| data.join(format!("processed/{key}.{ext}")).is_file());
        json!({"name":name,"raw":raw,"processed":processed})
    }))
}

pub async fn models() -> Result<Value> {
    let path = root().join("ml/models/model_registry.json");
    if !path.try_exists()? {
        return Ok(json!([]));
    }
    ensure!(path.metadata()?.len() <= 4_000_000, "Registry size limit");
    let mut v: Value = serde_json::from_slice(&tokio::fs::read(path).await?)?;
    let rows = v["models"]
        .as_array_mut()
        .context("Missing registry models")?;
    ensure!(rows.len() <= 100, "Registry model limit");
    for model in rows {
        ensure!(
            model.is_object()
                && model["id"].is_string()
                && model["features"].is_array()
                && model["metrics"].is_object()
                && model["importance"].is_object(),
            "Invalid model metadata"
        );
        model["status"] = "Offline Only".into();
    }
    Ok(v["models"].take())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Autoencoder {
    mean: Vec<f64>,
    scale: Vec<f64>,
    weights: Vec<Vec<Vec<f64>>>,
    biases: Vec<Vec<f64>>,
    pub(crate) threshold: f64,
    vectors: Vec<Vector>,
}
#[derive(Deserialize)]
struct Vector {
    input: Vec<f64>,
    score: f64,
}
impl Autoencoder {
    pub(crate) fn score(&self, input: &[f64]) -> Result<f64> {
        let n = input.len();
        ensure!(
            n == 10
                && self.mean.len() == n
                && self.scale.len() == n
                && self.scale.iter().all(|&s| s > 0.),
            "Invalid input or scaler"
        );
        ensure!(
            (1..=8).contains(&self.weights.len()) && self.weights.len() == self.biases.len(),
            "Invalid layer count"
        );
        let z: Vec<_> = (0..n)
            .map(|i| (input[i] - self.mean[i]) / self.scale[i])
            .collect();
        let mut x = z.clone();
        for (i, (w, b)) in self.weights.iter().zip(&self.biases).enumerate() {
            ensure!(
                w.len() == x.len()
                    && (1..=256).contains(&b.len())
                    && w.iter().all(|r| r.len() == b.len()),
                "Invalid layer dimensions"
            );
            let mut y = b.clone();
            for (row, xi) in w.iter().zip(&x) {
                for (v, wij) in y.iter_mut().zip(row) {
                    *v += xi * wij;
                }
            }
            ensure!(y.iter().all(|v| v.is_finite()), "Non-finite activation");
            if i + 1 < self.weights.len() {
                for v in &mut y {
                    *v = v.max(0.)
                }
            }
            x = y;
        }
        ensure!(x.len() == n, "Invalid reconstruction width");
        let score = x.iter().zip(z).map(|(a, b)| (a - b).powi(2)).sum::<f64>() / (n as f64);
        ensure!(score.is_finite(), "Non-finite score");
        Ok(score)
    }
}
pub(crate) fn load_ae(dir: &Path) -> Result<Autoencoder> {
    let registry = dir.join("model_registry.json");
    let path = dir.join("autoencoder.json");
    ensure!(
        registry.metadata()?.len() <= 4_000_000 && path.metadata()?.len() <= 2_000_000,
        "Artifact size limit"
    );
    let bytes = std::fs::read(path)?;
    let registry: Value = serde_json::from_slice(&std::fs::read(registry)?)?;
    let item = registry["models"]
        .as_array()
        .context("Registry")?
        .iter()
        .find(|m| m["id"] == "autoencoder")
        .context("Untrained autoencoder")?;
    ensure!(
        item["sha256"] == format!("{:x}", Sha256::digest(&bytes)),
        "Autoencoder checksum mismatch"
    );
    ensure!(
        item["features"]
            == json!([
                "connections",
                "orig_ip_bytes",
                "resp_ip_bytes",
                "orig_packets",
                "resp_packets",
                "failed_connections",
                "tcp_connections",
                "udp_connections",
                "icmp_connections",
                "duration_seconds"
            ])
            && item["dtype"] == "float64"
            && item["source"] == "IoT-23 closed-origin 60s v1",
        "Unsupported input contract"
    );
    let model: Autoencoder = serde_json::from_slice(&bytes)?;
    ensure!(
        item["threshold"].as_f64() == Some(model.threshold)
            && model.threshold >= 0.
            && (1..=4096).contains(&model.vectors.len()),
        "Invalid calibration or parity vectors"
    );
    for v in &model.vectors {
        let score = model.score(&v.input)?;
        let diff = (score - v.score).abs();
        ensure!(
            diff <= 1e-7 * (1. + v.score.abs())
                && (score >= model.threshold) == (v.score >= model.threshold),
            "Autoencoder parity mismatch"
        );
    }
    Ok(model)
}
fn validate_ae(dir: &Path) -> Result<String> {
    let model = load_ae(dir)?;
    let mut max_error: f64 = 0.;
    for v in &model.vectors {
        max_error = max_error.max((model.score(&v.input)? - v.score).abs());
    }
    Ok(format!(
        "AE {} vectors, max error {max_error:.2e}",
        model.vectors.len()
    ))
}
pub fn validate() -> Result<String> {
    let dir = root().join("ml/models");
    Ok(format!(
        "{} · {}",
        validate_ae(&dir)?,
        crate::forest::validate(&dir)?
    ))
}
pub async fn launch(app: Arc<App>, verify: bool) -> Result<()> {
    let ml = root().join("ml");
    let python = ml.join(if cfg!(windows) {
        ".venv/Scripts/python.exe"
    } else {
        ".venv/bin/python"
    });
    ensure!(python.is_file(), "Run uv sync --project ml first");
    let job = if verify {
        "verify_datasets.py"
    } else {
        "train.py"
    };
    let mut cmd = tokio::process::Command::new(python);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    let token = CancellationToken::new();
    let (mut child, run) = {
        let mut guard = app.job.lock().await;
        ensure!(guard.is_none(), "A dataset or training job is running");
        let run =
            sqlx::query("INSERT INTO ai_training_runs(job,started,status) VALUES(?,?,'Starting')")
                .bind(job)
                .bind(now())
                .execute(&app.pool)
                .await?
                .last_insert_rowid();
        let child = cmd
            .current_dir(&ml)
            .arg("-u")
            .arg("-E")
            .arg("-s")
            .arg(ml.join("scripts").join(job))
            .env("MPLCONFIGDIR", ml.join(".mpl"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        *guard = Some(token.clone());
        let mut s = app.sensor.lock().await;
        s.training = "Running".into();
        s.job_progress = if verify {
            "Checking source checksums"
        } else {
            "Preparing sample partitions"
        }
        .into();
        if !verify {
            s.validation = String::new();
        }
        (child, run)
    };
    let stdout = child
        .stdout
        .take()
        .context("Training progress stream missing")?;
    tokio::spawn(async move {
        use tokio::io::AsyncBufReadExt;
        let progress_app = app.clone();
        let progress = tokio::spawn(async move {
            let mut lines = tokio::io::BufReader::new(stdout).lines();
            let mut checked = 0;
            while let Ok(Some(line)) = lines.next_line().await {
                if verify {
                    checked += 1;
                    progress_app.sensor.lock().await.job_progress =
                        format!("Verified {checked} files");
                } else if line.starts_with("Training ")
                    && line.len() < 80
                    && line
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_'))
                {
                    progress_app.sensor.lock().await.job_progress = line;
                }
            }
        });
        let status = tokio::select! {
            result=child.wait()=>if result.is_ok_and(|s|s.success()){if verify{"Datasets verified"}else{"Training complete"}}else if verify{"Dataset verification failed"}else{"Training failed. Verify and preprocess datasets first."},
            _=token.cancelled()=>{let _=child.kill().await;"Cancelled"}
        };
        let _ = progress.await;
        let _ = sqlx::query("UPDATE ai_training_runs SET finished=?,status=? WHERE id=?")
            .bind(now())
            .bind(status)
            .bind(run)
            .execute(&app.pool)
            .await;
        let mut job = app.job.lock().await;
        let mut sensor = app.sensor.lock().await;
        sensor.training = status.into();
        sensor.job_progress.clear();
        *job = None;
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_bad_shape() {
        let artifact = Autoencoder {
            mean: vec![0.; 10],
            scale: vec![1.; 10],
            weights: vec![vec![]],
            biases: vec![vec![1.]],
            threshold: 0.,
            vectors: vec![],
        };
        assert!(artifact.score(&[1.; 10]).is_err());
    }
    #[test]
    fn offline_python_parity() {
        println!("{}", validate().unwrap());
    }
}
