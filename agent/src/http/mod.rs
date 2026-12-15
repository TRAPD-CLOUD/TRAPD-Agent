//! Shared HTTP client construction for **all** backend communication.
//!
//! Previously only `transport` built a TLS-pinned / mTLS client while
//! enrollment, heartbeat and config-pull each used a bare
//! `reqwest::Client::new()`.  That inconsistency meant a backend fronted by a
//! private CA would reject enrollment (bare client → unknown issuer) even
//! though event ingest worked — a confusing, hard-to-debug "enrollment is
//! unstable" failure.
//!
//! Every component now goes through [`build_client`] so the TLS posture,
//! timeouts and connection pooling are identical end-to-end.
//!
//! TLS material is read from the configuration directory (default
//! `/etc/trapd`, overridable via `TRAPD_CONFIG_DIR`):
//!
//! | File         | Purpose                                    |
//! |--------------|--------------------------------------------|
//! | `ca.crt`     | PEM CA certificate to **pin** the backend  |
//! | `agent.crt`  | PEM client certificate for **mTLS**        |
//! | `agent.key`  | PEM private key for the client certificate |
//!
//! `agent.crt`/`agent.key` (mTLS) are optional. `ca.crt` is **not**: the
//! control channel is *fail-closed*. Without a pinned `ca.crt` the agent
//! refuses to build a client (any CA the host trusts could otherwise MITM the
//! kill/isolate/install command channel) unless the operator explicitly accepts
//! the system trust store via `TRAPD_TLS_ALLOW_SYSTEM_ROOTS=1`.

use std::sync::Arc;
use std::time::Duration;

pub mod tls_pin;

use anyhow::{anyhow, Context, Result};
use reqwest::ClientBuilder;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::RootCertStore;
use tracing::{info, warn};

use crate::paths;
use tls_pin::PinningVerifier;

const USER_AGENT: &str = concat!("trapd-agent/", env!("CARGO_PKG_VERSION"));

/// Opt-out that lets the control channel fall back to the host's **system trust
/// store** when no `<config>/ca.crt` is provisioned. Unset by default so the
/// agent is fail-closed: a remote-control agent that receives `kill_pid` /
/// `isolate_network` / `install_package` must not trust every CA the host does.
/// Set to `1`/`true`/`yes`/`on` only when the backend is fronted by a
/// publicly-trusted CA and pinning is deliberately not used.
const ALLOW_SYSTEM_ROOTS_ENV: &str = "TRAPD_TLS_ALLOW_SYSTEM_ROOTS";

/// Buffer a control-plane reply only while it fits the endpoint's budget.
/// Enforce the limit on received chunks too, including replies without a length.
pub(crate) async fn bounded_body(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    if response.content_length().is_some_and(|n| n > max as u64) {
        anyhow::bail!("HTTP response exceeds the {max}-byte limit");
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > max - body.len() {
            anyhow::bail!("HTTP response exceeds the {max}-byte limit");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Small JSON replies from enrollment, session and audit endpoints.
pub(crate) const CONTROL_REPLY_BYTES: usize = 64 * 1024;

pub(crate) async fn control_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T> {
    Ok(serde_json::from_slice(
        &bounded_body(response, CONTROL_REPLY_BYTES).await?,
    )?)
}

/// Client tuned for the **enrollment / control plane**: short, bounded timeouts
/// so a stalled backend never hangs startup indefinitely.
///
/// Fail-closed: returns `Err` when the control channel cannot be secured (no
/// pinned `ca.crt` and no explicit opt-out, or a TLS build error). Callers must
/// not silently fall back to an unpinned/plain client.
pub fn control_client() -> Result<BackendClient> {
    build_client(Duration::from_secs(30), Duration::from_secs(10))
}

/// Client tuned for **event streaming**: a more generous request timeout to
/// accommodate large batches, still bounded so a flush can never hang forever.
/// Fail-closed identically to [`control_client`].
pub fn streaming_client() -> Result<BackendClient> {
    build_client(Duration::from_secs(60), Duration::from_secs(10))
}

// --- crypto provider ----------------------------------------------------------

/// The agent's rustls crypto provider: aws-lc-rs with the hybrid post-quantum
/// key exchange X25519MLKEM768 offered first.
///
/// The group list is set here rather than taken from the provider's default,
/// which puts X25519MLKEM768 first only with rustls' `prefer-post-quantum`
/// feature (not enabled: `default-features = false`). With `require_pq` only
/// X25519MLKEM768 is offered, so a peer without it fails the handshake instead
/// of falling back to a classical exchange.
pub fn crypto_provider(require_pq: bool) -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = if require_pq {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ]
    };
    provider
}

/// Install [`crypto_provider`] as the process-wide rustls default, once.
///
/// reqwest is built without a bundled provider and panics when a client is
/// built while no default is installed, so every client outside the backend
/// channel goes through [`plain_client_builder`], which calls this first.
pub fn install_default_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // Err only when another provider is installed already (none is: this is
        // the only installer in the process). Keep that one rather than panic.
        let _ = crypto_provider(false).install_default();
    });
}

/// Builder for a client that is **not** a backend channel (SIEM forwarding,
/// release CDN downloads, reachability probes): reqwest's own TLS setup with
/// the webpki roots and the agent's crypto provider. Backend traffic must use
/// [`control_client`] / [`streaming_client`] instead.
#[allow(clippy::disallowed_methods)] // the one sanctioned way to get a reqwest builder
pub fn plain_client_builder() -> ClientBuilder {
    install_default_provider();
    ClientBuilder::new()
}

/// Plain client without proxy for loopback test fixtures.
#[cfg(test)]
pub fn test_plain_client() -> reqwest::Client {
    plain_client_builder().no_proxy().build().unwrap()
}

// --- backend client -------------------------------------------------------------

/// TLS material read once when the client is built: a change of `ca.crt` or
/// the mTLS identity on disk still needs a restart, as before.
struct TlsMaterial {
    roots: RootCertStore,
    identity: Option<ClientIdentity>,
}

struct ClientInner {
    total_timeout: Duration,
    connect_timeout: Duration,
    material: TlsMaterial,
    state: Arc<tls_pin::PinState>,
    /// Policy generation the cached client was built for, and the client.
    current: std::sync::Mutex<(u64, reqwest::Client)>,
    /// Test clients never rebuild (no TLS material).
    fixed: bool,
}

/// Backend client that keeps connections alive **within** one TLS policy
/// generation and drops them all when the policy moves.
///
/// rustls checks pins only when a connection is established (and resumption
/// stays disabled, so every handshake is a full one that runs the verifier).
/// A pooled connection therefore carries the policy of its handshake. When a
/// signed config changes the pins or `require_pq_kex`, [`tls_pin::PinState`]
/// bumps its generation; the next [`BackendClient::current`] then builds a new
/// `reqwest::Client` with an empty pool. Requests started after the change can
/// only use connections whose handshake saw the new policy. Requests already in
/// flight finish on their old connection.
///
/// Cheap to clone; clones share the cached client.
#[derive(Clone)]
pub struct BackendClient(Arc<ClientInner>);

impl std::fmt::Debug for BackendClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendClient").finish_non_exhaustive()
    }
}

impl BackendClient {
    fn new(
        total_timeout: Duration,
        connect_timeout: Duration,
        material: TlsMaterial,
        state: Arc<tls_pin::PinState>,
    ) -> Result<Self> {
        let generation = state.generation();
        let client = build_reqwest(total_timeout, connect_timeout, &material, &state)?;
        Ok(Self(Arc::new(ClientInner {
            total_timeout,
            connect_timeout,
            material,
            state,
            current: std::sync::Mutex::new((generation, client)),
            fixed: false,
        })))
    }

    /// Wrap a ready-made client that is never rebuilt (unit tests against
    /// plain-HTTP loopback fixtures).
    #[cfg(test)]
    pub fn fixed(client: reqwest::Client) -> Self {
        Self::fixed_inner(client)
    }

    /// A client for a component that must never talk to the backend (offline
    /// mode): every TLS handshake is refused.
    pub fn unused() -> Result<Self> {
        Ok(Self::fixed_inner(refusing_client(
            Duration::from_secs(10),
            Duration::from_secs(10),
        )?))
    }

    /// Never-rebuilt client without proxy for plain-HTTP loopback test fixtures.
    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self::fixed(test_plain_client())
    }

    fn fixed_inner(client: reqwest::Client) -> Self {
        Self(Arc::new(ClientInner {
            total_timeout: Duration::from_secs(1),
            connect_timeout: Duration::from_secs(1),
            material: TlsMaterial {
                roots: RootCertStore::empty(),
                identity: None,
            },
            state: Arc::new(tls_pin::PinState::default()),
            current: std::sync::Mutex::new((0, client)),
            fixed: true,
        }))
    }

    /// The client for the current TLS policy. Rebuilt (new, empty connection
    /// pool) when the policy generation moved since the last call.
    pub fn current(&self) -> reqwest::Client {
        let inner = &*self.0;
        let mut cur = match inner.current.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if inner.fixed {
            return cur.1.clone();
        }
        // Read before building: a change during the build leaves the cache one
        // generation behind, so the next call rebuilds again.
        let generation = inner.state.generation();
        if cur.0 != generation {
            let rebuilt = build_reqwest(
                inner.total_timeout,
                inner.connect_timeout,
                &inner.material,
                &inner.state,
            )
            .or_else(|e| {
                // The material was valid when the client was first built, so this
                // is not expected. Never keep the old pool: refuse every connection
                // until the next policy change rebuilds.
                tracing::error!(error = %e, "TLS: cannot rebuild the backend client; refusing connections");
                refusing_client(inner.total_timeout, inner.connect_timeout)
            });
            match rebuilt {
                Ok(client) => *cur = (generation, client),
                // Both builds use fixed, valid settings; reaching this is a bug.
                // The cache stays stale, so the next request tries again.
                Err(e) => tracing::error!(error = %e, "TLS: cannot build a refusing client"),
            }
        }
        cur.1.clone()
    }

    pub fn get<U: reqwest::IntoUrl>(&self, url: U) -> reqwest::RequestBuilder {
        self.current().get(url)
    }

    pub fn post<U: reqwest::IntoUrl>(&self, url: U) -> reqwest::RequestBuilder {
        self.current().post(url)
    }

    pub fn head<U: reqwest::IntoUrl>(&self, url: U) -> reqwest::RequestBuilder {
        self.current().head(url)
    }
}

/// Whether the operator has explicitly opted into the system trust store.
fn system_roots_opt_in() -> bool {
    std::env::var(ALLOW_SYSTEM_ROOTS_ENV)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Build a [`BackendClient`] with:
///   - rustls TLS backend (memory-safe, no OpenSSL dependency) on aws-lc-rs,
///     offering the hybrid post-quantum key exchange first ([`crypto_provider`])
///   - **mandatory** CA certificate pinning (`<config>/ca.crt`), unless the
///     operator opts into the system trust store via `TRAPD_TLS_ALLOW_SYSTEM_ROOTS`
///   - optional SPKI pinning / observation of the presented chain
///     ([`tls_pin`])
///   - optional mTLS client identity (`<config>/agent.{crt,key}`)
///   - bounded total + connect timeouts
///   - a stable `User-Agent` carrying the agent version
///
/// Fail-closed: any unrecoverable TLS-configuration problem returns `Err`
/// instead of degrading to an unpinned client. A remote-control
/// agent must never ship commands/telemetry over a channel it could not pin.
pub fn build_client(total_timeout: Duration, connect_timeout: Duration) -> Result<BackendClient> {
    let material = TlsMaterial {
        roots: trust_anchors()?,
        identity: mtls_identity(paths::config_dir())?,
    };
    if material.identity.is_some() {
        info!("mTLS: client identity loaded");
    }
    BackendClient::new(
        total_timeout,
        connect_timeout,
        material,
        Arc::clone(tls_pin::global()),
    )
}

fn build_reqwest(
    total_timeout: Duration,
    connect_timeout: Duration,
    material: &TlsMaterial,
    state: &Arc<tls_pin::PinState>,
) -> Result<reqwest::Client> {
    base_builder(total_timeout, connect_timeout)
        .use_preconfigured_tls(tls_config(material, state)?)
        .build()
        .context("http: failed to build TLS client")
}

/// Idle backend connections are kept this long. The heartbeat (default every
/// 30 s) keeps its connection warm; a busy agent no longer pays a full TLS
/// handshake (now with a ~1.2 KB ML-KEM key share each way) per request.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Settings shared by every backend client, apart from TLS.
///
/// Connections are pooled. Pins are still checked on every connection the
/// agent *establishes*; [`BackendClient`] guarantees a policy change is never
/// answered by a connection established under the previous policy.
#[allow(clippy::disallowed_methods)] // backend channel: TLS is preconfigured below
fn base_builder(total_timeout: Duration, connect_timeout: Duration) -> ClientBuilder {
    install_default_provider();
    ClientBuilder::new()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(USER_AGENT)
        .timeout(total_timeout)
        .connect_timeout(connect_timeout)
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(4)
}

/// rustls configuration for the backend channel: trust anchors, the pinning
/// verifier, the optional client identity and the key-exchange policy.
fn tls_config(
    material: &TlsMaterial,
    state: &Arc<tls_pin::PinState>,
) -> Result<rustls::ClientConfig> {
    let require_pq = state.require_pq_kex();
    let verifier = PinningVerifier::new(material.roots.clone(), Arc::clone(state))?;
    let provider = Arc::new(crypto_provider(require_pq));
    // The hybrid exchange exists only in TLS 1.3; requiring it rules out 1.2.
    // Otherwise 1.2 stays available for middleboxes (approved TLS-inspection
    // proxies) that cannot do 1.3. A peer that can is protected against a
    // forced downgrade by TLS 1.3's downgrade sentinel and transcript hash.
    let versions: &[&'static rustls::SupportedProtocolVersion] = if require_pq {
        &[&rustls::version::TLS13]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("TLS: unsupported protocol version set")?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match &material.identity {
        Some((certs, key)) => builder
            .with_client_auth_cert(certs.clone(), key.clone_key())
            .context("mTLS: invalid client identity")?,
        None => builder.with_no_client_auth(),
    };
    finish_tls_config(&mut cfg);
    Ok(cfg)
}

fn finish_tls_config(cfg: &mut rustls::ClientConfig) {
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    // rustls skips `verify_server_cert` on resumed handshakes, so a cached session would bypass a
    // pin policy that changed after it was established. Every handshake must run the verifier.
    cfg.resumption = rustls::client::Resumption::disabled();
}

/// Verifier that accepts no server: the fail-closed stand-in when a rebuild of
/// the backend client fails.
#[derive(Debug)]
struct RefuseAll(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for RefuseAll {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Err(rustls::Error::General(
            "backend client unavailable after a TLS policy change".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("refused".into()))
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("refused".into()))
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn refusing_client(total_timeout: Duration, connect_timeout: Duration) -> Result<reqwest::Client> {
    let provider = Arc::new(crypto_provider(false));
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RefuseAll(provider)))
        .with_no_client_auth();
    Ok(base_builder(total_timeout, connect_timeout)
        .use_preconfigured_tls(cfg)
        .build()?)
}

/// `<config>/ca.crt` as the *only* trusted root, pinning the backend to that CA
/// (equivalent to HPKP without the header mechanism).
///
/// Fail-closed: a missing `ca.crt` is an error unless `TRAPD_TLS_ALLOW_SYSTEM_ROOTS`
/// is set; a present-but-unreadable/unparseable `ca.crt` is *always* an error
/// (never a silent fall-back to system roots, which would defeat pinning).
fn trust_anchors() -> Result<RootCertStore> {
    let path = paths::config_dir().join("ca.crt");
    if !pin_required(!matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound), system_roots_opt_in()).with_context(|| {
        format!(
            "TLS: no pinned CA at {} — refusing to open the control channel over the system \
             trust store (any host-trusted CA could MITM kill/isolate/install commands). \
             Provision a pinned CA at that path, or set {}=1 to explicitly accept system roots.",
            path.display(),
            ALLOW_SYSTEM_ROOTS_ENV,
        )
    })? {
        // Operator has explicitly accepted the system trust store. Still
        // INSECURE for a remote-control agent, so warn loudly every build.
        warn!(
            expected = %path.display(),
            env = ALLOW_SYSTEM_ROOTS_ENV,
            "TLS: no pinned CA — {ALLOW_SYSTEM_ROOTS_ENV} is set, trusting the system root \
             store for the command channel. This is INSECURE; provision ca.crt to pin."
        );
        return Ok(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        });
    }

    let pem = crate::paths::bounded_regular_bytes(&path, 1024 * 1024)
        .with_context(|| format!("TLS: cannot read pinned CA {}", path.display()))?;
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert =
            cert.with_context(|| format!("TLS: cannot parse pinned CA {}", path.display()))?;
        roots
            .add(cert)
            .with_context(|| format!("TLS: cannot use pinned CA {}", path.display()))?;
        count += 1;
    }
    if count == 0 {
        return Err(anyhow!(
            "TLS: pinned CA {} contains no certificate",
            path.display()
        ));
    }
    info!(ca = %path.display(), "TLS: pinning backend to custom CA");
    Ok(roots)
}

/// Pure pinning decision (factored out so it is testable without touching the
/// global config dir or process environment):
///   - `ca_exists`         → pin to the provisioned CA (`Ok(true)`).
///   - else `opt_in`       → system trust store is explicitly allowed (`Ok(false)`).
///   - else                → fail-closed (`Err`): no pin, no opt-out.
fn pin_required(ca_exists: bool, opt_in: bool) -> Result<bool> {
    if ca_exists {
        Ok(true)
    } else if opt_in {
        Ok(false)
    } else {
        Err(anyhow!(
            "control channel is unpinned and system roots are not opted in"
        ))
    }
}

type ClientIdentity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// Only a wholly absent identity permits bearer-only authentication.
fn mtls_identity(dir: &std::path::Path) -> Result<Option<ClientIdentity>> {
    fn absent(path: &std::path::Path) -> Result<bool> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e).context("mTLS: cannot inspect identity file"),
        }
    }
    let cert_path = dir.join("agent.crt");
    let key_path = dir.join("agent.key");
    if absent(&cert_path)? && absent(&key_path)? {
        return Ok(None);
    }
    let cert_pem = paths::bounded_regular_bytes(&cert_path, 1024 * 1024)
        .context("mTLS: cannot read certificate")?;
    let key_pem = paths::bounded_regular_bytes(&key_path, 64 * 1024)
        .context("mTLS: cannot read client key")?;
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("mTLS: invalid certificate chain")?;
    anyhow::ensure!(!certs.is_empty(), "mTLS: empty certificate chain");
    let key = PrivateKeyDer::from_pem_slice(&key_pem).context("mTLS: invalid client key")?;
    Ok(Some((certs, key)))
}

/// Normalise a backend base URL: trim whitespace and any trailing slashes so
/// callers can safely do `format!("{base}/api/...")` without producing `//`.
pub fn normalize_base_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    // --- loopback TLS server -------------------------------------------------

    const SERVER_CA: &str = include_str!("../../tests/fixtures/tls/server/ca.pem");
    const SERVER_LEAF: &str = include_str!("../../tests/fixtures/tls/server/leaf.pem");
    const SERVER_KEY: &str = include_str!("../../tests/fixtures/tls/server/leaf.key");

    /// What the loopback server saw: one entry per completed handshake (the
    /// negotiated key exchange group and protocol version), plus every
    /// accepted TCP connection.
    #[derive(Default)]
    struct Seen {
        accepted: std::sync::atomic::AtomicUsize,
        handshakes: std::sync::Mutex<Vec<(String, String)>>,
    }

    /// TLS server on 127.0.0.1 answering every request with `ok` on a
    /// keep-alive connection. `kx` restricts the server's key exchange groups.
    fn tls_server(kx: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> (u16, Arc<Seen>) {
        use rustls::pki_types::pem::PemObject;
        use std::io::{Read, Write};
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = kx;
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(rustls::DEFAULT_VERSIONS)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![
                        rustls::pki_types::CertificateDer::from_pem_slice(SERVER_LEAF.as_bytes())
                            .unwrap(),
                    ],
                    rustls::pki_types::PrivateKeyDer::from_pem_slice(SERVER_KEY.as_bytes())
                        .unwrap(),
                )
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Seen::default());
        let seen2 = Arc::clone(&seen);
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(sock) = sock else { return };
                seen2
                    .accepted
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let cfg = Arc::clone(&cfg);
                let seen = Arc::clone(&seen2);
                std::thread::spawn(move || {
                    let conn = rustls::ServerConnection::new(cfg).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, sock);
                    let mut recorded = false;
                    let mut req = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = match tls.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        if !recorded {
                            recorded = true;
                            let group = tls
                                .conn
                                .negotiated_key_exchange_group()
                                .map(|g| format!("{:?}", g.name()))
                                .unwrap_or_default();
                            let version = format!("{:?}", tls.conn.protocol_version());
                            seen.handshakes.lock().unwrap().push((group, version));
                        }
                        req.extend_from_slice(&buf[..n]);
                        while let Some(end) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            req.drain(..end + 4);
                            if tls
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    fn pq_server() -> (u16, Arc<Seen>) {
        use rustls::crypto::aws_lc_rs::kx_group;
        tls_server(vec![kx_group::X25519MLKEM768, kx_group::X25519])
    }

    fn classical_server() -> (u16, Arc<Seen>) {
        tls_server(vec![rustls::crypto::aws_lc_rs::kx_group::X25519])
    }

    /// Backend client trusting the loopback CA, with its own policy state.
    fn backend_client(state: Arc<super::tls_pin::PinState>) -> super::BackendClient {
        use rustls::pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from_pem_slice(SERVER_CA.as_bytes()).unwrap())
            .unwrap();
        super::BackendClient::new(
            Duration::from_secs(5),
            Duration::from_secs(2),
            super::TlsMaterial {
                roots,
                identity: None,
            },
            state,
        )
        .unwrap()
    }

    async fn fetch(client: &super::BackendClient, port: u16) -> reqwest::Result<String> {
        client
            .get(format!("https://localhost:{port}/"))
            .send()
            .await?
            .text()
            .await
    }

    fn leaf_pin() -> String {
        use rustls::pki_types::pem::PemObject;
        let leaf =
            rustls::pki_types::CertificateDer::from_pem_slice(SERVER_LEAF.as_bytes()).unwrap();
        super::tls_pin::encode_pin(&super::tls_pin::spki_pin(&leaf).unwrap())
    }

    fn enforce(pins: &[String]) -> super::tls_pin::PinPolicy {
        super::tls_pin::PinPolicy::from_lists(pins, &[]).0
    }

    const OTHER_PIN: &str = "RgIEHp8ygo95bEkxO3IrSBWdm8cGy1/QoyyqFCtJ6wo=";

    #[tokio::test]
    async fn hybrid_post_quantum_key_exchange_is_negotiated_with_a_capable_server() {
        let (port, seen) = pq_server();
        let client = backend_client(Arc::new(super::tls_pin::PinState::default()));
        assert_eq!(fetch(&client, port).await.unwrap(), "ok");
        let hs = seen.handshakes.lock().unwrap().clone();
        assert_eq!(hs, vec![("X25519MLKEM768".into(), "Some(TLSv1_3)".into())]);
    }

    #[tokio::test]
    async fn a_classical_only_server_still_works_without_the_requirement() {
        let (port, seen) = classical_server();
        let client = backend_client(Arc::new(super::tls_pin::PinState::default()));
        assert_eq!(fetch(&client, port).await.unwrap(), "ok");
        assert_eq!(seen.handshakes.lock().unwrap()[0].0, "X25519");
    }

    #[tokio::test]
    async fn require_pq_kex_refuses_a_classical_only_server() {
        let (port, seen) = classical_server();
        let state = Arc::new(super::tls_pin::PinState::default());
        state.set_require_pq_kex(true);
        let client = backend_client(Arc::clone(&state));
        assert!(fetch(&client, port).await.is_err());
        assert!(seen.handshakes.lock().unwrap().is_empty());

        let (pq_port, pq_seen) = pq_server();
        assert_eq!(fetch(&client, pq_port).await.unwrap(), "ok");
        assert_eq!(
            pq_seen.handshakes.lock().unwrap()[0],
            ("X25519MLKEM768".into(), "Some(TLSv1_3)".into())
        );
    }

    #[tokio::test]
    async fn connections_are_reused_while_the_policy_is_unchanged() {
        let (port, seen) = pq_server();
        let client = backend_client(Arc::new(super::tls_pin::PinState::default()));
        for _ in 0..3 {
            assert_eq!(fetch(&client, port).await.unwrap(), "ok");
        }
        assert_eq!(seen.accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(seen.handshakes.lock().unwrap().len(), 1);
    }

    /// Regression test for the pool: a pooled connection was verified under the
    /// policy of its handshake. A pin change must not be answered by it.
    #[tokio::test]
    async fn a_pin_change_is_never_answered_by_a_connection_from_the_old_policy() {
        let (port, seen) = pq_server();
        let state = Arc::new(super::tls_pin::PinState::default());
        state.set_enforcement(super::tls_pin::PinEnforcement::Enforce);
        let client = backend_client(Arc::clone(&state));
        assert_eq!(fetch(&client, port).await.unwrap(), "ok");

        // The server's key is no longer pinned: the warm connection must not be used.
        state.set_policy(enforce(&[OTHER_PIN.to_string()]));
        assert!(fetch(&client, port).await.is_err());
        assert_eq!(seen.accepted.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Pinned again: a fresh handshake under the new policy succeeds.
        state.set_policy(enforce(&[leaf_pin()]));
        assert_eq!(fetch(&client, port).await.unwrap(), "ok");
        assert_eq!(seen.accepted.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    /// Report-only (the current default): a mismatching chain still connects,
    /// over a fresh handshake that recorded the mismatch.
    #[tokio::test]
    async fn report_only_mismatch_connects_and_is_recorded() {
        let (port, seen) = pq_server();
        let state = Arc::new(super::tls_pin::PinState::default());
        let client = backend_client(Arc::clone(&state));
        state.set_policy(enforce(&[OTHER_PIN.to_string()]));
        assert_eq!(fetch(&client, port).await.unwrap(), "ok");
        let m = state.take_mismatches();
        assert_eq!(m.len(), 1);
        assert!(!m[0].enforced);
        assert_eq!(m[0].observed, [leaf_pin()]);

        // Switching to enforce drops the pooled connection and refuses.
        state.set_enforcement(super::tls_pin::PinEnforcement::Enforce);
        assert!(fetch(&client, port).await.is_err());
        assert_eq!(seen.accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn switching_on_require_pq_kex_drops_a_classical_connection() {
        let (port, _) = classical_server();
        let state = Arc::new(super::tls_pin::PinState::default());
        let client = backend_client(Arc::clone(&state));
        assert_eq!(fetch(&client, port).await.unwrap(), "ok");
        state.set_require_pq_kex(true);
        assert!(fetch(&client, port).await.is_err());
    }

    /// Against a real backend proxy (e.g. Caddy >= 2.10 with `tls internal`):
    /// `TRAPD_PQ_PROBE_URL=https://host:port/ TRAPD_PQ_PROBE_CA=/path/root.crt
    /// cargo test -p trapd-agent real_proxy_accepts -- --ignored`.
    /// `require_pq_kex` is on, so success proves X25519MLKEM768 was negotiated.
    #[tokio::test]
    #[ignore = "needs a running proxy, see doc comment"]
    async fn real_proxy_accepts_the_hybrid_key_exchange() {
        use rustls::pki_types::pem::PemObject;
        let url = std::env::var("TRAPD_PQ_PROBE_URL").expect("TRAPD_PQ_PROBE_URL");
        let ca =
            std::fs::read(std::env::var("TRAPD_PQ_PROBE_CA").expect("TRAPD_PQ_PROBE_CA")).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls::pki_types::CertificateDer::pem_slice_iter(&ca) {
            roots.add(c.unwrap()).unwrap();
        }
        let state = Arc::new(super::tls_pin::PinState::default());
        state.set_require_pq_kex(true);
        let client = super::BackendClient::new(
            Duration::from_secs(10),
            Duration::from_secs(5),
            super::TlsMaterial {
                roots,
                identity: None,
            },
            state,
        )
        .unwrap();
        let status = client.get(url).send().await.unwrap().status();
        println!("status {status} over X25519MLKEM768 / TLS 1.3");
    }

    /// Rough cost of one full handshake per key exchange (CPU time on both sides
    /// in-process, bytes on the wire). Not a benchmark: no network, no
    /// contention, debug or release as built. Run with
    /// `cargo test --release -p trapd-agent handshake_cost -- --ignored --nocapture`.
    #[test]
    #[ignore = "measurement, prints numbers"]
    fn handshake_cost_report() {
        use rustls::crypto::aws_lc_rs::kx_group;
        use rustls::pki_types::pem::PemObject;
        let server_cfg = |kx: &'static dyn rustls::crypto::SupportedKxGroup| {
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.kx_groups = vec![kx];
            Arc::new(
                rustls::ServerConfig::builder_with_provider(Arc::new(p))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![rustls::pki_types::CertificateDer::from_pem_slice(
                            SERVER_LEAF.as_bytes(),
                        )
                        .unwrap()],
                        rustls::pki_types::PrivateKeyDer::from_pem_slice(SERVER_KEY.as_bytes())
                            .unwrap(),
                    )
                    .unwrap(),
            )
        };
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from_pem_slice(SERVER_CA.as_bytes()).unwrap())
            .unwrap();
        // Like the agent: no resumption (and so no remembered key-exchange hint),
        // every handshake is a full one.
        let mut client_cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(super::crypto_provider(false)))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        super::finish_tls_config(&mut client_cfg);
        let client_cfg = Arc::new(client_cfg);
        for (name, kx) in [
            ("X25519", kx_group::X25519),
            ("X25519MLKEM768", kx_group::X25519MLKEM768),
        ] {
            let scfg = server_cfg(kx);
            let n = 200u32;
            let (mut c2s, mut s2c) = (0usize, 0usize);
            let start = std::time::Instant::now();
            for _ in 0..n {
                let mut c = rustls::ClientConnection::new(
                    Arc::clone(&client_cfg),
                    "localhost".try_into().unwrap(),
                )
                .unwrap();
                let mut sv = rustls::ServerConnection::new(Arc::clone(&scfg)).unwrap();
                let mut buf = Vec::new();
                while c.is_handshaking() || sv.is_handshaking() {
                    buf.clear();
                    while c.wants_write() {
                        c.write_tls(&mut buf).unwrap();
                    }
                    c2s += buf.len();
                    let mut rd = &buf[..];
                    while !rd.is_empty() {
                        sv.read_tls(&mut rd).unwrap();
                    }
                    sv.process_new_packets().unwrap();
                    buf.clear();
                    while sv.wants_write() {
                        sv.write_tls(&mut buf).unwrap();
                    }
                    s2c += buf.len();
                    let mut rd = &buf[..];
                    while !rd.is_empty() {
                        c.read_tls(&mut rd).unwrap();
                    }
                    c.process_new_packets().unwrap();
                }
                assert_eq!(
                    format!("{:?}", c.negotiated_key_exchange_group().unwrap().name()),
                    name
                );
            }
            let per = start.elapsed() / n;
            println!(
                "{name}: {per:?} per handshake (client+server CPU), \
                 {} B client->server, {} B server->client",
                c2s / n as usize,
                s2c / n as usize
            );
        }
    }

    #[test]
    fn generation_moves_only_on_a_real_change() {
        let state = super::tls_pin::PinState::default();
        let g0 = state.generation();
        state.set_policy(super::tls_pin::PinPolicy::default());
        state.set_require_pq_kex(false);
        assert_eq!(state.generation(), g0);
        state.set_require_pq_kex(true);
        state.set_policy(enforce(&[OTHER_PIN.to_string()]));
        assert_eq!(state.generation(), g0 + 2);
    }

    #[test]
    fn the_strict_provider_offers_only_the_hybrid_group() {
        let names = |p: rustls::crypto::CryptoProvider| -> Vec<String> {
            p.kx_groups
                .iter()
                .map(|g| format!("{:?}", g.name()))
                .collect()
        };
        assert_eq!(names(super::crypto_provider(true)), vec!["X25519MLKEM768"]);
        assert_eq!(
            names(super::crypto_provider(false)),
            vec!["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]
        );
    }

    #[tokio::test]
    async fn body_budget_applies_to_chunked_and_declared_lengths() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn reply(framing: &'static [u8]) -> reqwest::Response {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 1024];
                assert!(socket.read(&mut buf).await.unwrap() > 0);
                socket.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
                socket.write_all(framing).await.unwrap();
            });
            super::test_plain_client()
                .get(format!("http://{addr}/"))
                .send()
                .await
                .unwrap()
        }
        let chunked = b"Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n";
        assert_eq!(
            super::bounded_body(reply(chunked).await, 4).await.unwrap(),
            b"abcd"
        );
        assert!(super::bounded_body(reply(chunked).await, 3).await.is_err());
        let declared = b"Content-Length: 4\r\n\r\nabcd";
        assert!(super::bounded_body(reply(declared).await, 3).await.is_err());
    }

    #[tokio::test]
    async fn backend_client_rejects_plain_http_before_connecting() {
        let client = super::base_builder(Duration::from_secs(2), Duration::from_secs(1))
            .build()
            .unwrap();
        assert!(client
            .post("http://127.0.0.1/")
            .send()
            .await
            .unwrap_err()
            .is_builder());
    }

    #[test]
    fn partial_or_corrupt_identity_is_an_error() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&dir).unwrap();
        assert!(super::mtls_identity(&dir).unwrap().is_none());
        let key = dir.join("agent.key");
        std::fs::write(&key, "invalid").unwrap();
        assert!(super::mtls_identity(&dir).is_err());
        std::fs::write(dir.join("agent.crt"), "invalid").unwrap();
        assert!(super::mtls_identity(&dir).is_err());
        std::fs::remove_file(key).unwrap();
        assert!(super::mtls_identity(&dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    use super::{normalize_base_url, pin_required};

    #[test]
    fn tls_session_resumption_is_disabled_so_every_handshake_checks_the_pins() {
        let provider = Arc::new(super::crypto_provider(false));
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        super::finish_tls_config(&mut cfg);
        let dbg = format!("{:?}", cfg.resumption);
        let disabled = format!("{:?}", rustls::client::Resumption::disabled());
        assert_eq!(dbg, disabled);
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn pins_when_ca_present() {
        // A provisioned CA is always pinned, regardless of the opt-out.
        assert!(pin_required(true, false).unwrap());
        assert!(pin_required(true, true).unwrap());
    }

    #[test]
    fn fail_closed_without_ca_and_without_optout() {
        // The crux of H-B: no pinned CA and no explicit opt-out must refuse to
        // build a control-channel client (no silent system-root fall-back).
        assert!(pin_required(false, false).is_err());
    }

    #[test]
    fn system_roots_allowed_only_with_explicit_optout() {
        // System roots are used only when the operator opted in; the decision is
        // "do not pin" (Ok(false)), never an error.
        assert!(!pin_required(false, true).unwrap());
    }

    #[test]
    fn trims_trailing_slash() {
        assert_eq!(
            normalize_base_url("https://api.example.com/"),
            "https://api.example.com"
        );
    }

    #[test]
    fn trims_multiple_trailing_slashes() {
        assert_eq!(
            normalize_base_url("https://api.example.com///"),
            "https://api.example.com"
        );
    }

    #[test]
    fn trims_surrounding_whitespace() {
        assert_eq!(
            normalize_base_url("  https://api.example.com/  "),
            "https://api.example.com"
        );
    }

    #[test]
    fn leaves_clean_url_untouched() {
        assert_eq!(
            normalize_base_url("https://api.example.com"),
            "https://api.example.com"
        );
    }

    #[test]
    fn preserves_path_prefix() {
        assert_eq!(
            normalize_base_url("https://h.example.com/base/"),
            "https://h.example.com/base"
        );
    }
}
