use anyhow::{Context, Result, ensure};
use std::{fs::File, io::BufReader, net::SocketAddr, path::Path, sync::Arc};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Duration, timeout};
use tokio_rustls::{
    TlsAcceptor, TlsConnector, client,
    rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::ring,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName},
        server::WebPkiClientVerifier,
        version::TLS13,
    },
    server,
};

const HANDSHAKE: Duration = Duration::from_secs(8);
const PROTOCOL: &[u8] = b"iotguard-metadata/1";

// The development workspace selects rustls's ring backend for both peers.
// Its standard TLS 1.3 provider has no post-quantum key exchanges.
#[allow(deprecated)]
fn provider() -> Arc<tokio_rustls::rustls::crypto::CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// No wildcard, public, multicast, or implicit Internet-facing listener.
pub fn private_addr(text: &str) -> Result<SocketAddr> {
    let addr = text
        .parse::<SocketAddr>()
        .context("Expected numeric private or loopback IP and port")?;
    let allowed = match addr.ip().to_canonical() {
        std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
        std::net::IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
    };
    ensure!(
        allowed && addr.port() != 0,
        "Expected a private or loopback socket"
    );
    Ok(addr)
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).context("Missing PEM certificate")?;
    ensure!(file.metadata()?.len() <= 128 * 1024, "Oversize certificate");
    let certs = rustls_pemfile::certs(&mut BufReader::new(file)).collect::<Result<Vec<_>, _>>()?;
    ensure!(!certs.is_empty(), "PEM has no certificate");
    Ok(certs)
}

fn private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path).context("Missing local TLS key")?;
    ensure!(file.metadata()?.len() <= 64 * 1024, "Oversize TLS key");
    rustls_pemfile::private_key(&mut BufReader::new(file))?.context("Missing PEM key")
}

fn roots(directory: &Path) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in certificates(&directory.join("ca.pem"))? {
        store.add(cert)?;
    }
    Ok(store)
}

pub struct Collector {
    acceptor: TlsAcceptor,
    sensor_leaf: CertificateDer<'static>,
}

impl Collector {
    pub fn new(directory: &Path) -> Result<Self> {
        let provider = provider();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(roots(directory)?.into(), provider.clone())
                .build()?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                certificates(&directory.join("collector.pem"))?,
                private_key(&directory.join("collector.key"))?,
            )?;
        config.alpn_protocols = vec![PROTOCOL.to_vec()];
        let sensor_leaf = certificates(&directory.join("sensor.pem"))?.remove(0);
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            sensor_leaf,
        })
    }

    pub async fn accept(&self, socket: TcpStream) -> Result<server::TlsStream<TcpStream>> {
        private_addr(&socket.peer_addr()?.to_string())?;
        let stream = timeout(HANDSHAKE, self.acceptor.accept(socket)).await??;
        let conn = stream.get_ref().1;
        ensure!(
            conn.alpn_protocol() == Some(PROTOCOL),
            "Unsupported telemetry protocol"
        );
        ensure!(
            conn.peer_certificates().and_then(|chain| chain.first()) == Some(&self.sensor_leaf),
            "Unregistered sensor certificate"
        );
        Ok(stream)
    }
}

pub async fn bind(text: &str) -> Result<TcpListener> {
    Ok(TcpListener::bind(private_addr(text)?).await?)
}

pub struct Sender {
    connector: TlsConnector,
    address: SocketAddr,
    name: ServerName<'static>,
}

impl Sender {
    pub fn new(directory: &Path, address: &str, expected_name: Option<String>) -> Result<Self> {
        let address = private_addr(address)?;
        let name = ServerName::try_from(expected_name.unwrap_or_else(|| address.ip().to_string()))?;
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&TLS13])?
            .with_root_certificates(roots(directory)?)
            .with_client_auth_cert(
                certificates(&directory.join("sensor.pem"))?,
                private_key(&directory.join("sensor.key"))?,
            )?;
        config.alpn_protocols = vec![PROTOCOL.to_vec()];
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            address,
            name,
        })
    }

    pub async fn connect(&self) -> Result<client::TlsStream<TcpStream>> {
        let socket = timeout(HANDSHAKE, TcpStream::connect(self.address)).await??;
        let stream =
            timeout(HANDSHAKE, self.connector.connect(self.name.clone(), socket)).await??;
        ensure!(
            stream.get_ref().1.alpn_protocol() == Some(PROTOCOL),
            "Unsupported telemetry protocol"
        );
        Ok(stream)
    }
}
