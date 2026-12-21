//! No capture privileges required. Supply a Zeek JSON Lines stream on stdin.
#![forbid(unsafe_code)]

use anyhow::{Context, Result, ensure};
use iotguard_sensor::{MAX_FRAME, MAX_LINE, MAX_ROWS, Sender, project, send};
use std::{
    env,
    io::{BufRead, Read},
    path::Path,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    sync::mpsc,
    time::{MissedTickBehavior, interval, sleep},
};

fn read_stdin(dns: bool, tx: mpsc::Sender<Result<String>>) -> Result<()> {
    let mut input = std::io::stdin().lock();
    let mut line = String::new();
    let mut number = 0;
    loop {
        line.clear();
        if (&mut input)
            .take((MAX_LINE + 1) as u64)
            .read_line(&mut line)?
            == 0
        {
            return Ok(());
        }
        number += 1;
        ensure!(line.len() <= MAX_LINE, "Oversize input at line {number}");
        if line.trim().is_empty() {
            continue;
        }
        let value = project(&line, dns)
            .with_context(|| format!("Invalid Zeek metadata at line {number}"))?;
        if tx.blocking_send(Ok(value)).is_err() {
            return Ok(());
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let dns = match env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [arg] if arg == "--dns" => true,
        _ => anyhow::bail!("Usage: iotguard-sensor [--dns] < conn.log"),
    };
    let address = env::var("IOTGUARD_COLLECTOR")
        .context("Set IOTGUARD_COLLECTOR to a private lab address with port")?;
    let config = Sender::new(
        Path::new(".data/sensor"),
        &address,
        env::var("IOTGUARD_SERVER_NAME").ok(),
    )?;
    let (tx, mut rx) = mpsc::channel::<Result<String>>(256);
    std::thread::spawn(move || {
        if let Err(error) = read_stdin(dns, tx.clone()) {
            let _ = tx.blocking_send(Err(error));
        }
    });
    let mut socket = config.connect().await?;
    let mut timer = interval(Duration::from_secs(10));
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    timer.tick().await;
    let mut rows = 0;
    let mut data = Vec::new();
    loop {
        tokio::select! {
            next=rx.recv()=> {
                let Some(result)=next else {break};
                let line=result?;
                if data.len()+line.len()+1>MAX_FRAME || rows>=MAX_ROWS {
                    send(&mut socket,&data).await.context("Commit uncertain. Check the collector before retrying")?;
                    rows=0;
                    data.clear();
                }
                data.extend_from_slice(line.as_bytes());
                data.push(b'\n');
                rows+=1;
            }
            _=timer.tick()=> {
                if let Err(error)=send(&mut socket,&data).await {
                    if !data.is_empty() { return Err(error.context("Commit uncertain. Check the collector before retrying")); }
                    // Heartbeats never commit observations and can safely be retried.
                    loop {
                        sleep(Duration::from_secs(5)).await;
                        if let Ok(stream)=config.connect().await { socket=stream; break; }
                    }
                }
                data.clear();
                rows=0;
            }
        }
    }
    if !data.is_empty() {
        send(&mut socket, &data)
            .await
            .context("Commit uncertain. Check the collector before retrying")?;
    }
    socket.shutdown().await?;
    Ok(())
}
