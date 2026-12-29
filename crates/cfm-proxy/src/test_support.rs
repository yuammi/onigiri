//! Shared `#[cfg(test)]` utilities for `cfm-proxy`:
//! - Ephemeral localhost TLS certificates issued by a test-only CA.
//! - Programmatic MaxMind MMDB v2 binary builder (verified via `Reader::verify()`).
//! - Local mock HTTP/HTTPS/SOCKS5 upstream proxy servers & direct-hit canary target server.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use data_encoding::BASE64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

/// A private, ephemeral localhost CA and leaf shared only by this test process.
/// No CA is added to the OS trust store. Requires OpenSSL 3 on PATH.
struct TestPki {
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn test_pki() -> &'static TestPki {
    use std::{fs, process::Command, sync::OnceLock};
    static PKI: OnceLock<TestPki> = OnceLock::new();
    PKI.get_or_init(|| {
        let dir = tempfile::tempdir().expect("create TLS test directory");
        let openssl = |args: &[&str]| {
            let output = Command::new("openssl")
                .current_dir(dir.path())
                .args(args)
                .output()
                .expect("TLS tests require OpenSSL 3");
            assert!(output.status.success(), "OpenSSL failed: {}", String::from_utf8_lossy(&output.stderr));
        };
        openssl(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Onigiri ephemeral test CA",
            "-addext", "basicConstraints=critical,CA:TRUE"]);
        openssl(&["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key",
            "-out", "leaf.csr", "-subj", "/CN=localhost"]);
        fs::write(dir.path().join("leaf.ext"), "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n").unwrap();
        openssl(&["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-out", "leaf.pem", "-extfile", "leaf.ext"]);
        TestPki {
            ca: fs::read(dir.path().join("ca.pem")).unwrap(),
            cert: fs::read(dir.path().join("leaf.pem")).unwrap(),
            key: fs::read(dir.path().join("leaf.key")).unwrap(),
        }
    })
}

pub fn test_tls_acceptor() -> tokio_native_tls::TlsAcceptor {
    let identity = native_tls::Identity::from_pkcs8(&test_pki().cert, &test_pki().key)
        .expect("valid PKCS8 RSA-2048 identity");
    let acceptor = native_tls::TlsAcceptor::new(identity).expect("build tls acceptor");
    tokio_native_tls::TlsAcceptor::from(acceptor)
}

pub fn test_tls_connector() -> tokio_native_tls::TlsConnector {
    let ca = native_tls::Certificate::from_pem(&test_pki().ca).expect("valid CA pem");
    let connector = native_tls::TlsConnector::builder()
        .add_root_certificate(ca)
        .build()
        .expect("build tls connector");
    tokio_native_tls::TlsConnector::from(connector)
}

pub fn test_reqwest_ca_cert() -> reqwest::Certificate {
    reqwest::Certificate::from_pem(&test_pki().ca).expect("valid reqwest CA cert")
}

// ============================================================================
// Programmatic MaxMind MMDB v2 Binary Builder (Zero Committed Binary Fixtures)
// ============================================================================

#[derive(Debug, Clone)]
pub struct MmdbCityEntry {
    pub ip: IpAddr,
    pub prefix_len: u8,
    pub country_iso: String,
    pub country_name: String,
    pub city_name: String,
    pub time_zone: String,
    pub latitude: f64,
    pub longitude: f64,
}

#[derive(Clone, Copy)]
enum TrieSlot {
    Empty,
    Node(usize),
    Data(usize),
}

fn encode_mmdb_header(buf: &mut Vec<u8>, type_num: u8, size: usize) {
    let size_bits: u8 = if size < 29 {
        size as u8
    } else if size <= 284 {
        29
    } else {
        30
    };

    if type_num <= 7 {
        buf.push((type_num << 5) | size_bits);
    } else {
        buf.push(size_bits);
        buf.push(type_num - 7);
    }

    if (29..=284).contains(&size) {
        buf.push((size - 29) as u8);
    } else if size > 284 {
        let rem = (size - 285) as u16;
        buf.extend_from_slice(&rem.to_be_bytes());
    }
}

fn encode_mmdb_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    encode_mmdb_header(buf, 2, bytes.len());
    buf.extend_from_slice(bytes);
}

fn encode_mmdb_f64(buf: &mut Vec<u8>, v: f64) {
    encode_mmdb_header(buf, 3, 8);
    buf.extend_from_slice(&v.to_be_bytes());
}

fn encode_mmdb_uint(buf: &mut Vec<u8>, type_num: u8, val: u64) {
    let be = val.to_be_bytes();
    let first_non_zero = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    let slice = &be[first_non_zero..];
    encode_mmdb_header(buf, type_num, slice.len());
    buf.extend_from_slice(slice);
}

fn encode_mmdb_city_record(buf: &mut Vec<u8>, entry: &MmdbCityEntry) {
    // Top-level City map: { "country", "city", "location" }
    encode_mmdb_header(buf, 7, 3);

    encode_mmdb_str(buf, "country");
    encode_mmdb_header(buf, 7, 2);
    encode_mmdb_str(buf, "iso_code");
    encode_mmdb_str(buf, &entry.country_iso);
    encode_mmdb_str(buf, "names");
    encode_mmdb_header(buf, 7, 1);
    encode_mmdb_str(buf, "en");
    encode_mmdb_str(buf, &entry.country_name);

    encode_mmdb_str(buf, "city");
    encode_mmdb_header(buf, 7, 1);
    encode_mmdb_str(buf, "names");
    encode_mmdb_header(buf, 7, 1);
    encode_mmdb_str(buf, "en");
    encode_mmdb_str(buf, &entry.city_name);

    encode_mmdb_str(buf, "location");
    encode_mmdb_header(buf, 7, 4);
    encode_mmdb_str(buf, "latitude");
    encode_mmdb_f64(buf, entry.latitude);
    encode_mmdb_str(buf, "longitude");
    encode_mmdb_f64(buf, entry.longitude);
    encode_mmdb_str(buf, "time_zone");
    encode_mmdb_str(buf, &entry.time_zone);
    encode_mmdb_str(buf, "accuracy_radius");
    encode_mmdb_uint(buf, 5, 20);
}

/// Builds a valid MaxMind MMDB v2 binary database in memory (`record_size = 24`).
pub fn build_test_mmdb_bytes(ip_version: u16, entries: &[MmdbCityEntry]) -> Vec<u8> {
    assert!(ip_version == 4 || ip_version == 6);
    let total_bits: u8 = if ip_version == 4 { 32 } else { 128 };
    let mut nodes: Vec<[TrieSlot; 2]> = vec![[TrieSlot::Empty, TrieSlot::Empty]];
    let mut data_section = Vec::new();

    for entry in entries {
        let data_offset = data_section.len();
        encode_mmdb_city_record(&mut data_section, entry);

        let (bits, eff_prefix): (u128, u8) = match (ip_version, entry.ip) {
            (4, IpAddr::V4(v4)) => (u128::from(u32::from(v4)), entry.prefix_len),
            (6, IpAddr::V4(v4)) => (u128::from(u32::from(v4)), 96 + entry.prefix_len),
            (6, IpAddr::V6(v6)) => (u128::from(v6), entry.prefix_len),
            (4, IpAddr::V6(_)) => panic!("cannot insert IPv6 into IPv4-only MMDB"),
            _ => unreachable!(),
        };

        let mut node_idx = 0usize;
        for bit_pos in 0..eff_prefix {
            let shift = (total_bits - 1 - bit_pos) as u32;
            let bit = ((bits >> shift) & 1) as usize;
            if bit_pos + 1 == eff_prefix {
                nodes[node_idx][bit] = TrieSlot::Data(data_offset);
            } else {
                match nodes[node_idx][bit] {
                    TrieSlot::Node(next) => node_idx = next,
                    TrieSlot::Empty | TrieSlot::Data(_) => {
                        let new_idx = nodes.len();
                        nodes.push([TrieSlot::Empty, TrieSlot::Empty]);
                        nodes[node_idx][bit] = TrieSlot::Node(new_idx);
                        node_idx = new_idx;
                    }
                }
            }
        }
    }

    let node_count = nodes.len() as u32;
    let mut out = Vec::with_capacity(nodes.len() * 6 + 16 + data_section.len() + 256);

    for pair in &nodes {
        for slot in pair {
            let val: u32 = match *slot {
                TrieSlot::Empty => node_count,
                TrieSlot::Node(idx) => idx as u32,
                TrieSlot::Data(off) => node_count + 16 + off as u32,
            };
            let be = val.to_be_bytes();
            out.extend_from_slice(&be[1..4]);
        }
    }

    // Mandatory 16-byte zero separator between search tree and data section.
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data_section);

    // Metadata marker + metadata map.
    out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    encode_mmdb_header(&mut out, 7, 9);

    encode_mmdb_str(&mut out, "binary_format_major_version");
    encode_mmdb_uint(&mut out, 5, 2);

    encode_mmdb_str(&mut out, "binary_format_minor_version");
    encode_mmdb_uint(&mut out, 5, 0);

    encode_mmdb_str(&mut out, "build_epoch");
    encode_mmdb_uint(&mut out, 9, 1_760_000_000);

    encode_mmdb_str(&mut out, "database_type");
    encode_mmdb_str(&mut out, "GeoLite2-City");

    encode_mmdb_str(&mut out, "description");
    encode_mmdb_header(&mut out, 7, 1);
    encode_mmdb_str(&mut out, "en");
    encode_mmdb_str(&mut out, "Camoufox Test City DB");

    encode_mmdb_str(&mut out, "ip_version");
    encode_mmdb_uint(&mut out, 5, u64::from(ip_version));

    encode_mmdb_str(&mut out, "languages");
    encode_mmdb_header(&mut out, 11, 1);
    encode_mmdb_str(&mut out, "en");

    encode_mmdb_str(&mut out, "node_count");
    encode_mmdb_uint(&mut out, 6, u64::from(node_count));

    encode_mmdb_str(&mut out, "record_size");
    encode_mmdb_uint(&mut out, 5, 24);

    out
}

/// Builds a structurally valid MMDB v2 whose data record is incompatible with `geoip2::City`
/// (e.g. `"country"` encoded as a `u32` instead of a nested map, simulating a non-City MMDB).
pub fn build_test_non_city_mmdb_bytes(ip: IpAddr, prefix_len: u8) -> Vec<u8> {
    let ip_version: u16 = match ip {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    };
    let total_bits: u8 = if ip_version == 4 { 32 } else { 128 };
    let mut nodes: Vec<[TrieSlot; 2]> = vec![[TrieSlot::Empty, TrieSlot::Empty]];
    let mut data_section = Vec::new();

    // Top-level map with incompatible type for `country` (uint32 instead of City's Country map).
    encode_mmdb_header(&mut data_section, 7, 2);
    encode_mmdb_str(&mut data_section, "autonomous_system_number");
    encode_mmdb_uint(&mut data_section, 6, 13335);
    encode_mmdb_str(&mut data_section, "country");
    encode_mmdb_uint(&mut data_section, 6, 999);

    let bits: u128 = match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    };

    let mut node_idx = 0usize;
    for bit_pos in 0..prefix_len {
        let shift = (total_bits - 1 - bit_pos) as u32;
        let bit = ((bits >> shift) & 1) as usize;
        if bit_pos + 1 == prefix_len {
            nodes[node_idx][bit] = TrieSlot::Data(0);
        } else {
            let new_idx = nodes.len();
            nodes.push([TrieSlot::Empty, TrieSlot::Empty]);
            nodes[node_idx][bit] = TrieSlot::Node(new_idx);
            node_idx = new_idx;
        }
    }

    let node_count = nodes.len() as u32;
    let mut out = Vec::with_capacity(nodes.len() * 6 + 16 + data_section.len() + 256);
    for pair in &nodes {
        for slot in pair {
            let val: u32 = match *slot {
                TrieSlot::Empty => node_count,
                TrieSlot::Node(idx) => idx as u32,
                TrieSlot::Data(off) => node_count + 16 + off as u32,
            };
            let be = val.to_be_bytes();
            out.extend_from_slice(&be[1..4]);
        }
    }
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data_section);

    out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    encode_mmdb_header(&mut out, 7, 9);
    encode_mmdb_str(&mut out, "binary_format_major_version");
    encode_mmdb_uint(&mut out, 5, 2);
    encode_mmdb_str(&mut out, "binary_format_minor_version");
    encode_mmdb_uint(&mut out, 5, 0);
    encode_mmdb_str(&mut out, "build_epoch");
    encode_mmdb_uint(&mut out, 9, 1_760_000_000);
    encode_mmdb_str(&mut out, "database_type");
    encode_mmdb_str(&mut out, "GeoLite2-ASN");
    encode_mmdb_str(&mut out, "description");
    encode_mmdb_header(&mut out, 7, 1);
    encode_mmdb_str(&mut out, "en");
    encode_mmdb_str(&mut out, "Camoufox Test Non-City DB");
    encode_mmdb_str(&mut out, "ip_version");
    encode_mmdb_uint(&mut out, 5, u64::from(ip_version));
    encode_mmdb_str(&mut out, "languages");
    encode_mmdb_header(&mut out, 11, 1);
    encode_mmdb_str(&mut out, "en");
    encode_mmdb_str(&mut out, "node_count");
    encode_mmdb_uint(&mut out, 6, u64::from(node_count));
    encode_mmdb_str(&mut out, "record_size");
    encode_mmdb_uint(&mut out, 5, 24);
    out
}

// ============================================================================
// Direct-Hit Canary Target Server & Mock Proxies
// ============================================================================

pub struct CanaryTargetServer {
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

impl CanaryTargetServer {
    pub async fn spawn_echo() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let cancel = CancellationToken::new();
        let cancel_c = cancel.clone();

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = cancel_c.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((mut stream, _)) = res else { break };
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            while let Ok(n) = stream.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                }
            }
        });

        Self {
            addr,
            hits,
            cancel,
            handle,
        }
    }

    pub fn direct_hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    pub fn shutdown(self) {
        self.cancel.cancel();
        self.handle.abort();
    }
}

#[derive(Clone, Default)]
pub struct MockHttpProxyConfig {
    pub tls: bool,
    pub expected_auth: Option<(String, String)>,
    pub force_407: bool,
    pub early_connect_banner: Option<Vec<u8>>,
    pub status_override: Option<u16>,
    pub raw_header_bomb: bool,
    pub raw_response_override: Option<Vec<u8>>,
}

pub struct MockHttpProxyServer {
    pub addr: SocketAddr,
    pub requests_seen: Arc<Mutex<Vec<String>>>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

impl MockHttpProxyServer {
    pub async fn spawn(cfg: MockHttpProxyConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests_seen = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&requests_seen);
        let cancel = CancellationToken::new();
        let cancel_c = cancel.clone();
        let acceptor = if cfg.tls {
            Some(Arc::new(test_tls_acceptor()))
        } else {
            None
        };

        let handle = tokio::spawn(async move {
            let mut active = tokio::task::JoinSet::new();
            loop {
                while active.try_join_next().is_some() {}
                tokio::select! {
                    biased;
                    _ = cancel_c.cancelled() => {
                        active.abort_all();
                        while active.join_next().await.is_some() {}
                        break;
                    }
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let cfg = cfg.clone();
                        let seen = Arc::clone(&seen_c);
                        let acceptor = acceptor.clone();
                        let conn_cancel = cancel_c.clone();
                        active.spawn(async move {
                            if let Some(acc) = acceptor {
                                if let Ok(tls_stream) = acc.accept(tcp).await {
                                    handle_mock_http_proxy_conn(tls_stream, cfg, seen, conn_cancel).await;
                                }
                            } else {
                                handle_mock_http_proxy_conn(tcp, cfg, seen, conn_cancel).await;
                            }
                        });
                    }
                }
            }
        });

        Self {
            addr,
            requests_seen,
            cancel,
            handle,
        }
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.handle.await;
    }
}

async fn handle_mock_http_proxy_conn<S>(
    mut client: S,
    cfg: MockHttpProxyConfig,
    seen: Arc<Mutex<Vec<String>>>,
    cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let Ok(n) = client.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let leftover = &buf[header_end..];
    let first_line = head.lines().next().unwrap_or("").to_string();
    seen.lock().await.push(first_line.clone());

    if let Some(raw_resp) = cfg.raw_response_override {
        let _ = client.write_all(&raw_resp).await;
        let _ = client.flush().await;
        return;
    }

    if cfg.raw_header_bomb {
        let huge = format!(
            "HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n",
            "A".repeat(20 * 1024)
        );
        let _ = client.write_all(huge.as_bytes()).await;
        return;
    }

    if cfg.force_407 {
        let _ = client
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"mock\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    if let Some((ref u, ref p)) = cfg.expected_auth {
        let expected_hdr = format!("Basic {}", BASE64.encode(format!("{u}:{p}").as_bytes()));
        let actual = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("proxy-authorization:"))
            .and_then(|l| l.split_once(':'))
            .map(|(_, v)| v.trim().to_string());
        if actual.as_deref() != Some(expected_hdr.as_str()) {
            let _ = client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"mock\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }
    }

    if let Some(code) = cfg.status_override {
        let resp = format!("HTTP/1.1 {code} Err\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = client.write_all(resp.as_bytes()).await;
        return;
    }

    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        if let Some(banner) = cfg.early_connect_banner {
            let mut resp = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
            resp.extend_from_slice(&banner);
            let _ = client.write_all(&resp).await;
            let _ = client.flush().await;
            return;
        }

        let Ok(mut upstream) = TcpStream::connect(target).await else {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        };
        let _ = client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await;
        let _ = client.flush().await;
        if !leftover.is_empty() {
            let _ = upstream.write_all(leftover).await;
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
        }
        return;
    }

    // Plain HTTP proxy forwarding (used by reqwest HTTP proxy checks).
    if let Ok(parsed) = url::Url::parse(target) {
        let host = parsed.host_str().unwrap_or("127.0.0.1");
        let port = parsed.port_or_known_default().unwrap_or(80);
        let Ok(mut upstream) = TcpStream::connect((host, port)).await else {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        };
        let mut origin_path = parsed.path().to_string();
        if let Some(q) = parsed.query() {
            origin_path.push('?');
            origin_path.push_str(q);
        }
        let mut rewritten = format!("{method} {origin_path} HTTP/1.1\r\n");
        for line in head.lines().skip(1) {
            if line.is_empty() {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("proxy-") || lower.starts_with("connection:") {
                continue;
            }
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("Connection: close\r\n\r\n");
        let _ = upstream.write_all(rewritten.as_bytes()).await;
        if !leftover.is_empty() {
            let _ = upstream.write_all(leftover).await;
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5SeenTarget {
    pub atyp: u8,
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Default)]
pub struct MockSocks5Config {
    pub expected_auth: Option<(String, String)>,
    pub force_reject_methods: bool,
    pub force_rep: Option<u8>,
    /// Optional target redirect (lets domain `ATYP=0x03` tests resolve locally inside the mock proxy!).
    pub redirect_target: Option<SocketAddr>,
    pub reply_bnd_atyp: Option<u8>,
    pub early_payload: Option<Vec<u8>>,
}

pub struct MockSocks5Server {
    pub addr: SocketAddr,
    pub seen_targets: Arc<Mutex<Vec<Socks5SeenTarget>>>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

impl MockSocks5Server {
    pub async fn spawn(cfg: MockSocks5Config) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_targets = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen_targets);
        let cancel = CancellationToken::new();
        let cancel_c = cancel.clone();

        let handle = tokio::spawn(async move {
            let mut active = tokio::task::JoinSet::new();
            loop {
                while active.try_join_next().is_some() {}
                tokio::select! {
                    biased;
                    _ = cancel_c.cancelled() => {
                        active.abort_all();
                        while active.join_next().await.is_some() {}
                        break;
                    }
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { break };
                        let cfg = cfg.clone();
                        let seen = Arc::clone(&seen_c);
                        let conn_cancel = cancel_c.clone();
                        active.spawn(async move {
                            handle_mock_socks5_conn(stream, cfg, seen, conn_cancel).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            seen_targets,
            cancel,
            handle,
        }
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.handle.await;
    }
}

async fn handle_mock_socks5_conn(
    mut client: TcpStream,
    cfg: MockSocks5Config,
    seen: Arc<Mutex<Vec<Socks5SeenTarget>>>,
    cancel: CancellationToken,
) {
    let mut greet = [0u8; 2];
    if client.read_exact(&mut greet).await.is_err() || greet[0] != 0x05 {
        return;
    }
    let mut methods = vec![0u8; greet[1] as usize];
    if client.read_exact(&mut methods).await.is_err() {
        return;
    }

    if cfg.force_reject_methods {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return;
    }

    if let Some((ref exp_u, ref exp_p)) = cfg.expected_auth {
        if !methods.contains(&0x02) {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return;
        }
        if client.write_all(&[0x05, 0x02]).await.is_err() {
            return;
        }
        let mut head = [0u8; 2];
        if client.read_exact(&mut head).await.is_err() || head[0] != 0x01 {
            return;
        }
        let mut ubuf = vec![0u8; head[1] as usize];
        if client.read_exact(&mut ubuf).await.is_err() {
            return;
        }
        let mut plen = [0u8; 1];
        if client.read_exact(&mut plen).await.is_err() {
            return;
        }
        let mut pbuf = vec![0u8; plen[0] as usize];
        if client.read_exact(&mut pbuf).await.is_err() {
            return;
        }
        if ubuf == exp_u.as_bytes() && pbuf == exp_p.as_bytes() {
            let _ = client.write_all(&[0x01, 0x00]).await;
        } else {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return;
        }
    } else {
        if !methods.contains(&0x00) {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return;
        }
        if client.write_all(&[0x05, 0x00]).await.is_err() {
            return;
        }
    }

    let mut req = [0u8; 4];
    if client.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
        return;
    }
    let atyp = req[3];
    let host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            if client.read_exact(&mut b).await.is_err() {
                return;
            }
            std::net::Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            if client.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut d = vec![0u8; len[0] as usize];
            if client.read_exact(&mut d).await.is_err() {
                return;
            }
            String::from_utf8_lossy(&d).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            if client.read_exact(&mut b).await.is_err() {
                return;
            }
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => return,
    };
    let mut port_b = [0u8; 2];
    if client.read_exact(&mut port_b).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_b);

    seen.lock().await.push(Socks5SeenTarget {
        atyp,
        host: host.clone(),
        port,
    });

    if let Some(rep) = cfg.force_rep {
        let _ = client
            .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }

    let mut reply = match cfg.reply_bnd_atyp.unwrap_or(0x01) {
        0x03 => {
            let dom = b"bnd.mock.local";
            let mut r = vec![0x05, 0x00, 0x00, 0x03, dom.len() as u8];
            r.extend_from_slice(dom);
            r.extend_from_slice(&[0x1F, 0x90]);
            r
        }
        0x04 => {
            let mut r = vec![0x05, 0x00, 0x00, 0x04];
            r.extend_from_slice(&[0u8; 15]);
            r.push(1);
            r.extend_from_slice(&[0x1F, 0x90]);
            r
        }
        _ => vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90],
    };

    if let Some(early) = cfg.early_payload {
        reply.extend_from_slice(&early);
        let _ = client.write_all(&reply).await;
        let _ = client.flush().await;
        return;
    }

    let dial_addr = match cfg.redirect_target {
        Some(addr) => addr.to_string(),
        None => {
            if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
    };

    let Ok(mut upstream) = TcpStream::connect(dial_addr).await else {
        let _ = client
            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    };

    let _ = client.write_all(&reply).await;
    let _ = client.flush().await;
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {}
        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
    }
}
