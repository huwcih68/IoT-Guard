use crate::{
    App,
    database::{Tx, audit, events},
    root,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use tokio::fs;

fn model_key(model: &str) -> Result<&'static str> {
    match model {
        "random_forest" => Ok("native_sha256"),
        "autoencoder" => Ok("sha256"),
        _ => bail!("Only the approved IoT-23 forest and autoencoder support offline scoring"),
    }
}
fn check_digest(hash: &str) -> Result<()> {
    ensure!(
        hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit()),
        "Invalid artifact digest"
    );
    Ok(())
}
async fn selected(tx: &mut Tx<'_>, slot: &str) -> Result<Option<(String, String)>> {
    Ok(
        sqlx::query_as("SELECT model,version FROM offline_selection WHERE slot=?")
            .bind(slot)
            .fetch_optional(&mut **tx)
            .await?,
    )
}
async fn approved(model: &str) -> Result<(Value, String)> {
    let field = model_key(model)?;
    let rows = crate::inference::models().await?;
    let info = rows
        .as_array()
        .context("Untrained")?
        .iter()
        .find(|r| r["id"] == model)
        .context("Unregistered model")?;
    let hash = info[field].as_str().context("Native export missing")?;
    check_digest(hash)?;
    Ok((info.clone(), hash.to_string()))
}
async fn verify(dir: &Path, model: &str) -> Result<()> {
    let dir = dir.to_owned();
    let rf = model == "random_forest";
    tokio::task::spawn_blocking(move || -> Result<()> {
        if rf {
            crate::forest::load(&dir)?;
        } else {
            crate::inference::load_ae(&dir)?;
        }
        Ok(())
    })
    .await?
}
pub async fn import(app: &App, path: &Path) -> Result<String> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file()
            && !meta.is_symlink()
            && meta.len() <= 16 * 1024 * 1024
            && path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json")),
        "Select a numeric IoTGuard JSON export"
    );
    let bytes = fs::read(path).await?;
    let hash = format!("{:x}", Sha256::digest(&bytes));
    for model in ["random_forest", "autoencoder"] {
        let (info, expected) = approved(model).await?;
        if hash != expected {
            continue;
        }
        // Only bytes matching the local trusted registry are eligible. No pickle loader.
        let dir = root().join("ml/models");
        verify(&dir, model).await?;
        let mut tx = app.pool.begin().await?;
        sqlx::query("INSERT INTO ai_models VALUES(?,?,?) ON CONFLICT(id,version) DO UPDATE SET metadata=excluded.metadata").bind(model).bind(&hash).bind(info.to_string()).execute(&mut *tx).await?;
        audit(&mut tx, "import_verified_model").await?;
        tx.commit().await?;
        return Ok(format!("Registered {model} · verified numeric export"));
    }
    bail!("File differs from approved numeric exports. Only registered JSON models are accepted.")
}
pub async fn select(app: &App, requested: Option<String>) -> Result<()> {
    let _guard = app.writer.lock().await;
    let mut tx = app.pool.begin().await?;
    let current = selected(&mut tx, "active").await?;
    let (model, prior) = if let Some(m) = requested {
        (m, None)
    } else {
        let (m, h) = selected(&mut tx, "previous")
            .await?
            .context("No previous selection")?;
        (m, Some(h))
    };
    let (info, hash) = approved(&model).await?;
    ensure!(
        prior.as_ref().is_none_or(|p| p == &hash),
        "Previous version changed. Validate the new export first."
    );
    verify(&root().join("ml/models"), &model).await?;
    if current.as_ref() == Some(&(model.clone(), hash.clone())) {
        return Ok(());
    }
    sqlx::query("INSERT INTO ai_models VALUES(?,?,?) ON CONFLICT(id,version) DO UPDATE SET metadata=excluded.metadata").bind(&model).bind(&hash).bind(info.to_string()).execute(&mut *tx).await?;
    if let Some((old, version)) = current {
        sqlx::query("INSERT OR REPLACE INTO offline_selection VALUES('previous',?,?)")
            .bind(old)
            .bind(version)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("INSERT OR REPLACE INTO offline_selection VALUES('active',?,?)")
        .bind(model)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        if prior.is_some() {
            "rollback_offline"
        } else {
            "activate_offline"
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
pub async fn score(app: &App, id: &str) -> Result<()> {
    let _guard = app.writer.lock().await;
    let mut tx = app.pool.begin().await?;
    let (model, hash) = selected(&mut tx, "active")
        .await?
        .context("Choose an offline model")?;
    ensure!(
        approved(&model).await?.1 == hash,
        "Revalidate and select this model after retraining"
    );
    let source: String = sqlx::query_scalar("SELECT source FROM monitoring_sessions WHERE id=?")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    ensure!(
        source == "Imported",
        "Models are limited to imported Zeek logs"
    );
    let rows = events(&mut tx, id).await?;
    let key = model.clone();
    let predictions = tokio::task::spawn_blocking(move || {
        crate::scoring::score(&root().join("ml/models"), &rows, &key)
    })
    .await??;
    ensure!(
        approved(&model).await?.1 == hash,
        "Artifact was updated. Retry after validation."
    );
    sqlx::query("DELETE FROM offline_scores WHERE session=? AND model=? AND version=?")
        .bind(id)
        .bind(&model)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
    for batch in predictions.chunks(500) {
        sqlx::query("INSERT INTO offline_scores SELECT ?,?,?,value->>'origin',value->>'ts',value FROM json_each(?)")
            .bind(id).bind(&model).bind(&hash).bind(serde_json::to_string(batch)?).execute(&mut *tx).await?;
    }
    audit(&mut tx, "score_offline").await?;
    tx.commit().await?;
    Ok(())
}
pub async fn read(tx: &mut Tx<'_>, id: &str, rows: &Value) -> Result<Value> {
    let active = selected(tx, "active").await?;
    let previous = selected(tx, "previous").await?;
    if let Some((m, h)) = &active
        && !approved(m).await.is_ok_and(|(_, expected)| expected == *h)
    {
        return Ok(
            json!({"active":null,"previous":previous.map(|v|v.0),"compatible":false,"predictions":[]}),
        );
    }
    let imported: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM monitoring_sessions WHERE source='Imported' AND id=?)",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await?;
    let compatible = imported && crate::scoring::compatible(rows);
    let predictions:String=sqlx::query_scalar("SELECT json_group_array(json(result) ORDER BY ts) FROM offline_scores o JOIN offline_selection s USING(model,version) WHERE session=? AND slot='active'").bind(id).fetch_one(&mut **tx).await?;
    Ok(
        json!({"active":active.as_ref().map(|v|&v.0),"previous":previous.map(|v|v.0),"compatible":compatible,"predictions":serde_json::from_str::<Value>(&predictions)?}),
    )
}
