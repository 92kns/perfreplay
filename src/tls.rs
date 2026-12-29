//! Local CA and per-host certificates.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::{ServerConfig, crypto};

pub const CERT_FILE: &str = "perfreplay-ca.pem";
const KEY_FILE: &str = "perfreplay-ca.key";

/// Creates the CA in `dir` unless it is already there. Returns the cert path.
pub fn ensure_ca(dir: &Path) -> Result<PathBuf> {
    let (cert_path, key_path) = (dir.join(CERT_FILE), dir.join(KEY_FILE));
    if cert_path.exists() && key_path.exists() {
        return Ok(cert_path);
    }
    std::fs::create_dir_all(dir)?;
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "perfreplay test CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = params.self_signed(&key)?;
    write_private(&key_path, &key.serialize_pem())?;
    std::fs::write(&cert_path, cert.pem())?;
    Ok(cert_path)
}

fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())?;
    Ok(())
}

struct Resolver {
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Resolver")
    }
}

impl Resolver {
    fn mint(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        if let Some(found) = self.cache.lock().unwrap().get(host) {
            return Ok(found.clone());
        }
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        params
            .distinguished_name
            .push(DnType::CommonName, "perfreplay leaf");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = std::time::SystemTime::now();
        let day = std::time::Duration::from_secs(86_400);
        params.not_before = (now - day).into();
        params.not_after = (now + 90 * day).into();
        let cert = params.signed_by(&self.leaf_key, &self.issuer)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let certified = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cert.der().to_vec())],
            crypto::aws_lc_rs::sign::any_supported_type(&key)?,
        ));
        self.cache
            .lock()
            .unwrap()
            .insert(host.to_owned(), certified.clone());
        Ok(certified)
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name().unwrap_or("localhost");
        self.mint(host)
            .inspect_err(|e| eprintln!("certificate for {host}: {e:#}"))
            .ok()
    }
}

pub struct Configs {
    h2: Arc<ServerConfig>,
    h1: Arc<ServerConfig>,
}

impl Configs {
    /// Leaf certificates for `hosts` are minted here, not during handshakes.
    pub fn new<'a>(dir: &Path, hosts: impl Iterator<Item = &'a String>) -> Result<Self> {
        let read = |f| std::fs::read_to_string(dir.join(f)).with_context(|| format!("reading {f}"));
        let ca_key = KeyPair::from_pem(&read(KEY_FILE)?)?;
        let issuer = Issuer::from_ca_cert_pem(&read(CERT_FILE)?, ca_key)?;
        let resolver = Arc::new(Resolver {
            issuer,
            leaf_key: KeyPair::generate()?,
            cache: Mutex::default(),
        });
        for host in hosts {
            resolver.mint(host)?;
        }
        let build = |alpn: &[&[u8]]| -> Result<Arc<ServerConfig>> {
            let provider = Arc::new(crypto::aws_lc_rs::default_provider());
            let mut c = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(resolver.clone());
            c.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
            Ok(Arc::new(c))
        };
        Ok(Self {
            h2: build(&[b"h2", b"http/1.1"])?,
            h1: build(&[b"http/1.1"])?,
        })
    }

    pub fn select(&self, h2: bool) -> Arc<ServerConfig> {
        if h2 { self.h2.clone() } else { self.h1.clone() }
    }
}
