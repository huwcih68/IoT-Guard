use anyhow::Result;
use iotguard_sensor::*;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use std::{fs, path::Path};
use tempfile::{TempDir, tempdir};
use tokio::{io::AsyncWriteExt, net::TcpListener};

#[tokio::test]
async fn command_line_sender_flushes_at_eof_and_projects_fields() -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let files = certificates()?;
    let collector = Collector::new(files.path())?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = files.path().join(".data/sensor");
    fs::create_dir_all(&cfg)?;
    for name in ["sensor.pem", "sensor.key", "ca.pem"] {
        fs::copy(files.path().join(name), cfg.join(name))?;
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_iotguard-sensor"))
        .current_dir(files.path())
        .env("IOTGUARD_COLLECTOR", listener.local_addr()?.to_string())
        .env("IOTGUARD_SERVER_NAME", "localhost")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    for _ in 0..2 {
        input.write_all(br#"{"ts":1,"id.orig_h":"10.1.1.10","id.resp_h":"192.0.2.10","orig_bytes":33,"payload":"not for transport"}"#)?;
        input.write_all(b"\n")?;
    }
    drop(input);
    let accepted =
        tokio::time::timeout(std::time::Duration::from_secs(10), listener.accept()).await??;
    let mut socket = collector.accept(accepted.0).await?;
    let wire = String::from_utf8(receive(&mut socket).await?)?;
    assert!(!wire.contains("payload") && !wire.contains("not for transport"));
    assert_eq!(wire.lines().count(), 2);
    acknowledge(&mut socket).await?;
    let output = tokio::task::spawn_blocking(move || child.wait_with_output()).await??;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn leaf(
    dir: &Path,
    issuer: &Issuer<'_, KeyPair>,
    stem: &str,
    usage: ExtendedKeyUsagePurpose,
) -> Result<()> {
    let mut params = CertificateParams::new(vec!["localhost".into()])?;
    params.extended_key_usages.push(usage);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, issuer)?;
    fs::write(dir.join(format!("{stem}.pem")), cert.pem())?;
    fs::write(dir.join(format!("{stem}.key")), key.serialize_pem())?;
    Ok(())
}

fn certificates() -> Result<TempDir> {
    let tmp = tempdir()?;
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec![])?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    let ca = params.self_signed(&key)?;
    fs::write(tmp.path().join("ca.pem"), ca.pem())?;
    let issuer = Issuer::new(params, key);
    leaf(
        tmp.path(),
        &issuer,
        "collector",
        ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    leaf(
        tmp.path(),
        &issuer,
        "sensor",
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    leaf(
        tmp.path(),
        &issuer,
        "second",
        ExtendedKeyUsagePurpose::ClientAuth,
    )?;
    Ok(tmp)
}

#[tokio::test]
async fn mutual_tls_metadata_ack_and_heartbeat() -> Result<()> {
    let files = certificates()?;
    let collector = Collector::new(files.path())?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let sender = Sender::new(
        files.path(),
        &listener.local_addr()?.to_string(),
        Some("localhost".into()),
    )?;
    let text = project(
        r#"{"ts":10,"_path":"conn","id.orig_h":"10.0.0.1","id.resp_h":"203.0.113.12","orig_bytes":100}"#,
        false,
    )?;
    let (reader, writer) = tokio::join!(
        async {
            let mut stream = collector.accept(listener.accept().await?.0).await?;
            assert_eq!(receive(&mut stream).await?, text.as_bytes());
            acknowledge(&mut stream).await?;
            assert!(receive(&mut stream).await?.is_empty());
            acknowledge(&mut stream).await
        },
        async {
            let mut stream = sender.connect().await?;
            send(&mut stream, text.as_bytes()).await?;
            send(&mut stream, &[]).await
        }
    );
    reader?;
    writer
}

#[tokio::test]
async fn same_ca_different_client_is_rejected() -> Result<()> {
    let files = certificates()?;
    let collector = Collector::new(files.path())?;
    for ext in ["pem", "key"] {
        fs::copy(
            files.path().join(format!("second.{ext}")),
            files.path().join(format!("sensor.{ext}")),
        )?;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let sender = Sender::new(
        files.path(),
        &listener.local_addr()?.to_string(),
        Some("localhost".into()),
    )?;
    let (reader, _) = tokio::join!(
        async { collector.accept(listener.accept().await.unwrap().0).await },
        sender.connect()
    );
    assert!(reader.is_err());
    Ok(())
}

#[tokio::test]
async fn wrong_server_name_fails_closed() -> Result<()> {
    let files = certificates()?;
    let collector = Collector::new(files.path())?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let sender = Sender::new(
        files.path(),
        &listener.local_addr()?.to_string(),
        Some("wrong.invalid".into()),
    )?;
    let (reader, writer) = tokio::join!(
        async { collector.accept(listener.accept().await.unwrap().0).await },
        sender.connect()
    );
    assert!(writer.is_err() && reader.is_err());
    Ok(())
}

#[test]
fn metadata_allowlist_removes_payload_and_disables_dns_by_default() -> Result<()> {
    let input = r#"{"ts":10,"id.orig_h":"192.168.0.1","id.resp_h":"203.0.113.1","orig_pkts":4,"uri":"private","password":"private","payload":"private","uid":"private"}"#;
    let projected = project(input, false)?;
    assert!(!projected.contains("private"));
    assert!(projected.contains("orig_pkts"));
    let counters = project(
        &input.replace(
            "\"orig_pkts\":4",
            "\"orig_pkts\":4,\"orig_ip_bytes\":90,\"resp_ip_bytes\":42",
        ),
        false,
    )?;
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&counters)?["resp_ip_bytes"],
        42
    );
    let dns = r#"{"ts":10,"id.orig_h":"192.168.0.1","id.resp_h":"203.0.113.1","query":"example.test","answers":["192.0.2.44","private"]}"#;
    assert!(project(dns, false).is_err());
    assert!(!project(dns, true)?.contains("private"));
    assert!(project(&dns.replace("example.test", "private/user?test"), true).is_err());
    assert!(project(&"x".repeat(MAX_LINE + 1), false).is_err());
    Ok(())
}

#[test]
fn rejects_unspecified_public_or_unbounded_peers() {
    for addr in [
        "0.0.0.0:8443",
        "[::]:8443",
        "203.0.113.1:1",
        "10.0.0.1:0",
        "example.test:443",
    ] {
        assert!(private_addr(addr).is_err());
    }
    assert!(private_addr("[fd00::12]:8443").is_ok());
    assert!(private_addr("192.168.1.5:8443").is_ok());
}

#[tokio::test]
async fn rejects_oversize_and_truncated_data_before_commit() -> Result<()> {
    for (size, bytes) in [(MAX_FRAME + 1, 0), (20, 5)] {
        let (mut tx, mut rx) = tokio::io::duplex(64);
        tx.write_u32(size as u32).await?;
        tx.write_all(&vec![0; bytes]).await?;
        tx.shutdown().await?;
        assert!(receive(&mut rx).await.is_err());
    }
    Ok(())
}
