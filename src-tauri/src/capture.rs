use crate::{
    App,
    parsers::{MAX_EVENTS, packet, projection, wireshark},
};
use anyhow::{Context, Result, bail, ensure};
use shared_core::Event;
use std::{process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::{mpsc, watch},
    time::{interval, timeout},
};

#[derive(Clone, Copy, PartialEq)]
pub enum Control {
    Run,
    Pause,
    Stop,
}

fn local_name(line: &str) -> Option<&str> {
    let (index, rest) = line.split_once(". ")?;
    index.parse::<u16>().ok()?;
    let name = rest.split_whitespace().next()?;
    #[cfg(windows)]
    if !name.starts_with(r"\Device\NPF_") {
        return None;
    }
    #[cfg(not(windows))]
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || name.starts_with('-')
        || matches!(
            name,
            "any" | "bluetooth-monitor" | "dbus-system" | "dbus-session" | "nflog" | "nfqueue"
        )
    {
        return None;
    }
    Some(name)
}
async fn list() -> Result<Vec<String>> {
    let out = timeout(
        Duration::from_secs(8),
        wireshark("dumpcap")?.arg("-D").output(),
    )
    .await??;
    ensure!(
        out.status.success(),
        "Capture permission or driver required"
    );
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| local_name(l).is_some())
        .map(str::to_owned)
        .collect())
}
pub async fn interfaces(app: &App) -> Result<()> {
    let result = list().await;
    let mut sensor = app.sensor.lock().await;
    ensure!(!sensor.running, "Stop the current capture first");
    sensor.error = None;
    match result {
        Ok(names) => {
            sensor.state = if names.is_empty() {
                "Sensor Unavailable"
            } else {
                "Disconnected"
            }
            .into();
            sensor.interfaces = names;
        }
        Err(e) => {
            sensor.state = if e.to_string().contains("permission") {
                "Permission Required"
            } else {
                "Sensor Unavailable"
            }
            .into();
            sensor.error = Some(e.to_string());
            sensor.interfaces.clear();
        }
    }
    Ok(())
}
pub async fn start(app: Arc<App>, interface: String) -> Result<()> {
    ensure!(
        app.sensor.lock().await.interfaces.contains(&interface)
            && list().await?.contains(&interface),
        "Refresh interfaces and select an authorized local adapter"
    );
    let name = local_name(&interface)
        .context("Not a local adapter")?
        .to_owned();
    let id = uuid::Uuid::new_v4().to_string();
    let (tx, rx) = watch::channel(Control::Run);
    {
        let mut sensor = app.sensor.lock().await;
        ensure!(!sensor.running, "Capture already running");
        sensor.running = true;
        sensor.paused = false;
        sensor.live_id = Some(id.clone());
        sensor.interface = Some(interface);
        sensor.state = "Connecting".into();
        sensor.error = None;
        sensor.control = Some(tx);
    }
    tokio::spawn(async move {
        let res = worker(&app, &id, &name, rx).await;
        let mut s = app.sensor.lock().await;
        s.control = None;
        s.running = false;
        s.paused = false;
        s.live_id = None;
        s.state = "Disconnected".into();
        if let Err(e) = res {
            let msg = e.to_string();
            s.state = if msg.contains("permission") {
                "Permission Required"
            } else if msg.contains("limit") {
                "Disconnected"
            } else {
                "Sensor Unavailable"
            }
            .into();
            s.error = Some(msg);
        }
    });
    Ok(())
}
pub async fn control(app: &App, action: &str) -> Result<()> {
    let mut s = app.sensor.lock().await;
    let next = match action {
        "pause" if !s.paused => Control::Pause,
        "resume" if s.paused => Control::Run,
        "stop" => Control::Stop,
        _ => bail!("Invalid capture transition"),
    };
    let tx = s.control.as_ref().context("No active capture")?;
    ensure!(*tx.borrow() != Control::Stop, "Capture is stopping");
    tx.send(next).context("Capture worker stopped")?;
    s.error = None;
    s.paused = next == Control::Pause;
    s.state = match next {
        Control::Stop => "Disconnected",
        Control::Run => "Connecting",
        Control::Pause => "Paused",
    }
    .into();
    Ok(())
}

// Windows Npcap identifies a physical interface by its stable GUID. An index
// can be reassigned on hot-plug. Never fall back to the new occupant of a slot.
#[cfg(windows)]
async fn wait_for_adapter<F, Fut>(name: &str, mut enumerate: F, delay: Duration) -> Result<String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<String>>>,
{
    let guid = name
        .strip_prefix(r"\Device\NPF_{")
        .and_then(|s| s.strip_suffix('}'))
        .context("Capture ended. Select the adapter again")?;
    uuid::Uuid::parse_str(guid).context("Adapter has no persistent ID")?;
    loop {
        tokio::time::sleep(delay).await;
        if let Some(line) = enumerate()
            .await?
            .into_iter()
            .find(|line| local_name(line) == Some(name))
        {
            return Ok(line);
        }
    }
}

#[cfg(windows)]
async fn recover(app: &App, name: &str, rx: &mut watch::Receiver<Control>) -> Result<()> {
    {
        let mut s = app.sensor.lock().await;
        if *rx.borrow() != Control::Run {
            return Ok(());
        }
        s.state = "Sensor Unavailable".into();
        s.error = Some("Capture interrupted. Waiting up to 30s for the same adapter.".into());
    }
    let wait = wait_for_adapter(name, list, Duration::from_secs(2));
    tokio::select! {
        biased;
        changed = rx.changed() => changed?,
        result = timeout(Duration::from_secs(30), wait) => {
            let line = result.context("Adapter unavailable after 30s. Refresh interfaces.")??;
            let mut s = app.sensor.lock().await;
            if *rx.borrow() == Control::Run {
                s.interfaces.retain(|v| local_name(v) != Some(name));
                s.interfaces.push(line.clone());
                s.interface = Some(line);
                s.error = None;
                s.state = "Connecting".into();
            }
        }
    }
    Ok(())
}

async fn read_pipe(
    app: &App,
    name: &str,
    send: mpsc::Sender<Event>,
    mut rx: watch::Receiver<Control>,
) -> Result<()> {
    loop {
        let mode = *rx.borrow_and_update();
        match mode {
            Control::Pause => {
                rx.changed().await?;
                continue;
            }
            Control::Stop => return Ok(()),
            Control::Run => {}
        }
        let mut capture = wireshark("dumpcap")?;
        capture.args(["-q", "-p", "-i", name, "-s", "512", "-w", "-"]);
        #[cfg(test)]
        {
            ensure!(
                name == r"\Device\NPF_Loopback",
                "Test adapter is restricted to loopback"
            );
            capture.args(["-f","udp and src host 127.0.0.1 and dst host 127.0.0.1 and src port 50987 and dst port 50988"]);
        }
        let mut dump = capture.spawn()?;
        let input: Stdio = dump
            .stdout
            .take()
            .context("Capture adapter unavailable")?
            .try_into()?;
        let mut analyzer = wireshark("tshark")?;
        analyzer.args(["-r", "-"]).stdin(input);
        projection(&mut analyzer);
        let mut analyzer = analyzer.spawn()?;
        let mut lines =
            BufReader::new(analyzer.stdout.take().context("No capture output")?).lines();
        let mut observed = false;
        let mut interrupted = false;
        loop {
            tokio::select! {
                biased;
                changed=rx.changed()=>{changed?;break;}
                result=lines.next_line()=>{
                    let Some(line) = result? else {
                        interrupted = true;
                        break;
                    };
                    let e=packet(&line)?;
                    send.send(e).await.context("Capture consumer closed")?;
                    observed = true;
                    let mut s=app.sensor.lock().await;
                    if !s.paused && *rx.borrow()==Control::Run{s.state="Connected".into();}
                }
            }
        }
        let _ = dump.kill().await;
        let _ = analyzer.kill().await;
        if interrupted {
            ensure!(
                observed,
                "Capture stopped before receiving data. Check capture permission, adapter and driver."
            );
            #[cfg(windows)]
            recover(app, name, &mut rx).await?;
            #[cfg(not(windows))]
            bail!("Capture stopped. Refresh and verify the adapter before resuming.");
        }
    }
}

#[cfg(all(test, windows))]
#[tokio::test]
async fn recovery_waits_for_the_exact_adapter_and_honors_stop() -> Result<()> {
    let name = r"\Device\NPF_{12345678-0000-4444-aaaa-bbbbccccdddd}";
    let other = r"1. \Device\NPF_{12345678-0000-4444-aaaa-bbbbcccceeee} (other)";
    let restored = format!("7. {name} (returned)");
    let mut polls = 0;
    let result = wait_for_adapter(
        name,
        || {
            polls += 1;
            let mut rows = vec![other.to_owned()];
            if polls == 2 {
                rows.push(restored.clone());
            }
            std::future::ready(Ok(rows))
        },
        Duration::ZERO,
    )
    .await?;
    assert_eq!(polls, 2);
    assert_eq!(result, restored);
    assert!(wait_for_adapter("1", list, Duration::ZERO).await.is_err());
    let temp = tempfile::tempdir_in(crate::root().join("src-tauri/target"))?;
    let app = App::open(&temp.path().join("cancel.sqlite")).await?;
    let (tx, mut rx) = watch::channel(Control::Run);
    let stop = async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        tx.send(Control::Stop).unwrap();
    };
    let (check, ()) = tokio::join!(
        timeout(Duration::from_secs(1), recover(&app, name, &mut rx)),
        stop
    );
    check??;
    assert!(*rx.borrow() == Control::Stop);
    app.pool.close().await;
    Ok(())
}
async fn worker(app: &App, id: &str, name: &str, rx: watch::Receiver<Control>) -> Result<()> {
    let (send, mut recv) = mpsc::channel(1024);
    let producer = read_pipe(app, name, send, rx);
    let consumer = async {
        let mut rows = Vec::new();
        let mut seen = 0;
        let mut ticks = interval(Duration::from_secs(2));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let mut end = false;
            tokio::select! {
                value=recv.recv()=>match value{
                    Some(row)=>{rows.push(row);if rows.len()<2048 && seen+rows.len()<MAX_EVENTS{continue;}},
                    None=>end=true
                },
                _=ticks.tick()=>{}
            }
            if !rows.is_empty() {
                seen += rows.len();
                app.append(
                    id,
                    &format!("Live · {name}"),
                    "Live",
                    std::mem::take(&mut rows),
                    0,
                )
                .await?;
                ensure!(
                    seen < MAX_EVENTS,
                    "Capture limit reached. Start another session."
                );
            }
            if end {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::pin!(consumer);
    tokio::select! {
        result=producer=>{consumer.await?;result},
        result=&mut consumer=>result
    }
}

#[cfg(all(test, windows))]
#[tokio::test]
#[ignore = "Requires local Npcap loopback permission and the two reserved test ports"]
async fn authorized_loopback() -> Result<()> {
    use tokio::{net::UdpSocket, time::sleep};
    let temp = tempfile::tempdir_in(crate::root().join("src-tauri/target"))?;
    let app = App::open(&temp.path().join("loopback.sqlite")).await?;
    let sender = UdpSocket::bind("127.0.0.1:50987").await?;
    let sink = UdpSocket::bind("127.0.0.1:50988").await?;
    sender.connect(sink.local_addr()?).await?;
    interfaces(&app).await?;
    let adapter = app
        .sensor
        .lock()
        .await
        .interfaces
        .iter()
        .find(|s| local_name(s) == Some(r"\Device\NPF_Loopback"))
        .context("Missing Npcap loopback")?
        .clone();
    start(app.clone(), adapter).await?;
    for round in 0..2 {
        if round > 0 {
            control(&app, "resume").await?;
        }
        for _ in 0..45 {
            sender.send(b"IoTGuard loopback test").await?;
            sleep(Duration::from_millis(150)).await;
            let s = app.sensor.lock().await;
            ensure!(s.running, "Capture failed: {:?}", s.error);
            if s.state == "Connected" {
                break;
            }
        }
        ensure!(
            app.sensor.lock().await.state == "Connected",
            "No loopback observation"
        );
        if round == 0 {
            control(&app, "pause").await?;
            sleep(Duration::from_millis(700)).await;
            ensure!(app.sensor.lock().await.paused, "Pause failed");
        }
    }
    control(&app, "stop").await?;
    timeout(Duration::from_secs(8), async {
        while app.sensor.lock().await.running {
            sleep(Duration::from_millis(50)).await
        }
    })
    .await?;
    let snapshot = app.snapshot(None).await?;
    let rows = snapshot["events"].as_array().unwrap();
    ensure!(
        rows.len() >= 2
            && rows.iter().all(|v| v["src"] == "127.0.0.1"
                && v["dst"] == "127.0.0.1"
                && v["sport"] == 50987
                && v["dport"] == 50988),
        "Unexpected loopback metadata"
    );
    println!(
        "Captured {} test datagrams across pause and resume",
        rows.len()
    );
    app.pool.close().await;
    Ok(())
}
