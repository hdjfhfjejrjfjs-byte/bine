#![forbid(unsafe_code)]

pub mod arti_engine;
pub mod control;
pub mod error;
pub mod external_engine;
pub mod proxy_bridge;

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, Socksaddr, SystemDialer};

pub use arti_engine::ArtiTorEngine;
pub use control::{
    ControlConn, ControlEvent, ControlResponse, KeyVal, LogSeverity, ProtocolInfo,
    compute_safecookie_hashes,
};
pub use error::BineError;
pub use external_engine::ExternalTorEngine;
pub use proxy_bridge::ProxyBridge;

#[derive(Clone, Default)]
pub struct TorStartConfig {
    pub executable_path: Option<String>,
    pub extra_args: Vec<String>,
    pub data_directory: Option<PathBuf>,
    pub temp_data_dir_base: Option<PathBuf>,
    pub torrc_options: HashMap<String, String>,
    pub bridge_lines: Vec<String>,
    pub dialer: Option<Arc<dyn Dialer>>,
    pub bootstrap_on_start: bool,
}

enum EngineVariant {
    Arti(ArtiTorEngine),
    External(Box<ExternalTorEngine>),
}

/// Dual-engine pure-Rust Tor outbound:
/// - Uses embedded `arti-client` (`rustls`/`ring`, zero C, zero OpenSSL) by default.
/// - Seamlessly falls back to `ExternalTorEngine` (Tor ControlPort + `ProxyBridge`)
///   when `executable_path` is explicitly configured.
pub struct TorOutbound {
    engine: EngineVariant,
}

impl TorOutbound {
    pub async fn start(cfg: TorStartConfig) -> Result<Arc<Self>, BineError> {
        let dialer = cfg
            .dialer
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));

        if let Some(exe) = cfg
            .executable_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ext = ExternalTorEngine::start(
                exe,
                &cfg.extra_args,
                cfg.data_directory.as_deref(),
                cfg.temp_data_dir_base.as_deref(),
                &cfg.torrc_options,
                dialer,
            )
            .await?;
            return Ok(Arc::new(Self {
                engine: EngineVariant::External(Box::new(ext)),
            }));
        }

        let mut bridges = cfg.bridge_lines;
        if let Some(b_opt) = cfg.torrc_options.get("Bridge") {
            for line in b_opt.lines() {
                let t = line.trim();
                if !t.is_empty() {
                    bridges.push(t.to_string());
                }
            }
        }
        let arti = ArtiTorEngine::start(
            cfg.data_directory.as_deref(),
            &bridges,
            dialer,
            cfg.bootstrap_on_start,
        )
        .await?;
        Ok(Arc::new(Self {
            engine: EngineVariant::Arti(arti),
        }))
    }

    pub fn is_embedded_arti(&self) -> bool {
        matches!(self.engine, EngineVariant::Arti(_))
    }

    pub async fn close(&self) {
        match &self.engine {
            EngineVariant::Arti(a) => a.close(),
            EngineVariant::External(e) => e.close().await,
        }
    }
}

#[async_trait]
impl Dialer for TorOutbound {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        match &self.engine {
            EngineVariant::Arti(a) => a.dial_stream(cancel, destination).await.map_err(Into::into),
            EngineVariant::External(e) => {
                e.dial_stream(cancel, destination).await.map_err(Into::into)
            }
        }
    }

    async fn listen_packet(
        &self,
        _cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP is not supported over Tor outbound",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sing::SocksHost;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_embedded_arti_engine_initializes_with_custom_sing_dialer() {
        let tmp = std::env::temp_dir().join(format!("bine-arti-test-{}", rand::random::<u64>()));
        let outbound = TorOutbound::start(TorStartConfig {
            executable_path: None,
            extra_args: Vec::new(),
            data_directory: Some(tmp.clone()),
            temp_data_dir_base: None,
            torrc_options: HashMap::new(),
            bridge_lines: Vec::new(),
            dialer: Some(Arc::new(SystemDialer::default())),
            bootstrap_on_start: false,
        })
        .await
        .expect("start embedded Arti TorOutbound");
        assert!(outbound.is_embedded_arti());
        outbound.close().await;
        let _ = tokio::fs::remove_dir_all(&tmp).await;
    }

    #[tokio::test]
    async fn test_control_port_safecookie_proxybridge_and_socks5_e2e() {
        // 1. Target echo server behind `SystemDialer`.
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = target_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // 2. Cookie file for SAFECOOKIE auth.
        let tmp_dir =
            std::env::temp_dir().join(format!("bine-ctrl-test-{}", rand::random::<u64>()));
        tokio::fs::create_dir_all(&tmp_dir).await.unwrap();
        let cookie_path = tmp_dir.join("control_auth_cookie");
        let cookie = [0x42u8; 32];
        tokio::fs::write(&cookie_path, cookie).await.unwrap();

        // 3. Mock Tor SOCKS5 listener that chains through the configured `Socks5Proxy` (`ProxyBridge`)!
        let proxy_cfg: Arc<parking_lot::Mutex<Option<(String, String, String)>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let proxy_cfg_socks = proxy_cfg.clone();

        let tor_socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tor_socks_addr = tor_socks_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut client, _)) = tor_socks_listener.accept().await {
                let mut greet = [0u8; 3];
                client.read_exact(&mut greet).await.unwrap();
                client.write_all(&[0x05, 0x00]).await.unwrap();

                let mut hdr = [0u8; 4];
                client.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0], 0x05);
                assert_eq!(hdr[1], 0x01);
                let dst_bytes = match hdr[3] {
                    0x01 => {
                        let mut b = vec![0x01];
                        let mut rest = [0u8; 6];
                        client.read_exact(&mut rest).await.unwrap();
                        b.extend_from_slice(&rest);
                        b
                    }
                    0x03 => {
                        let l = client.read_u8().await.unwrap();
                        let mut b = vec![0x03, l];
                        let mut rest = vec![0u8; usize::from(l) + 2];
                        client.read_exact(&mut rest).await.unwrap();
                        b.extend_from_slice(&rest);
                        b
                    }
                    _ => unreachable!(),
                };

                // Connect upstream via `ProxyBridge` configured over ControlPort!
                let (p_addr, p_user, p_pass) = proxy_cfg_socks.lock().clone().unwrap();
                let mut bridge_conn = tokio::net::TcpStream::connect(&p_addr).await.unwrap();
                bridge_conn.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
                let mut m = [0u8; 2];
                bridge_conn.read_exact(&mut m).await.unwrap();
                assert_eq!(m, [0x05, 0x02]);
                let mut auth = vec![0x01, p_user.len() as u8];
                auth.extend_from_slice(p_user.as_bytes());
                auth.push(p_pass.len() as u8);
                auth.extend_from_slice(p_pass.as_bytes());
                bridge_conn.write_all(&auth).await.unwrap();
                let mut aresp = [0u8; 2];
                bridge_conn.read_exact(&mut aresp).await.unwrap();
                assert_eq!(aresp, [0x01, 0x00]);

                let mut creq = vec![0x05, 0x01, 0x00];
                creq.extend_from_slice(&dst_bytes);
                bridge_conn.write_all(&creq).await.unwrap();
                let mut cresp = [0u8; 10];
                bridge_conn.read_exact(&mut cresp).await.unwrap();
                assert_eq!(cresp[1], 0x00);

                client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut bridge_conn).await;
            }
        });

        // 4. Mock Tor ControlPort server speaking RFC Tor Control protocol.
        let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_addr = ctrl_listener.local_addr().unwrap();
        let cookie_path_str = cookie_path.to_string_lossy().to_string();
        tokio::spawn(async move {
            let Ok((stream, _)) = ctrl_listener.accept().await else {
                return;
            };
            let (rd, mut wr) = stream.into_split();
            let mut reader = BufReader::new(rd);
            let mut expected_client_hash = [0u8; 32];

            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let cmd = line.trim_end_matches(['\r', '\n']);
                if cmd == "PROTOCOLINFO" {
                    let msg = format!(
                        "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{}\"\r\n250-VERSION Tor=\"0.4.8.12\"\r\n250 OK\r\n",
                        cookie_path_str.replace('\\', "\\\\")
                    );
                    wr.write_all(msg.as_bytes()).await.unwrap();
                } else if let Some(c_nonce_hex) = cmd.strip_prefix("AUTHCHALLENGE SAFECOOKIE ") {
                    let c_nonce_vec = hex::decode(c_nonce_hex.trim()).unwrap();
                    let mut c_nonce = [0u8; 32];
                    c_nonce.copy_from_slice(&c_nonce_vec);
                    let s_nonce = [0x99u8; 32];
                    let (s_hash, c_hash) = compute_safecookie_hashes(&cookie, &c_nonce, &s_nonce);
                    expected_client_hash = c_hash;
                    let msg = format!(
                        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
                        hex::encode(s_hash),
                        hex::encode(s_nonce)
                    );
                    wr.write_all(msg.as_bytes()).await.unwrap();
                } else if let Some(c_hash_hex) = cmd.strip_prefix("AUTHENTICATE ") {
                    assert_eq!(hex::decode(c_hash_hex.trim()).unwrap(), expected_client_hash);
                    wr.write_all(b"250 OK\r\n").await.unwrap();
                } else if cmd.starts_with("SETEVENTS") {
                    wr.write_all(b"650 NOTICE Bootstrapped 100% (done): Done\r\n250 OK\r\n")
                        .await
                        .unwrap();
                } else if let Some(rest) = cmd.strip_prefix("RESETCONF ") {
                    let mut p_addr = String::new();
                    let mut p_user = String::new();
                    let mut p_pass = String::new();
                    for tok in rest.split_whitespace() {
                        if let Some((k, v)) = tok.split_once('=') {
                            match k {
                                "Socks5Proxy" => p_addr = v.trim_matches('"').to_string(),
                                "Socks5ProxyUsername" => p_user = v.trim_matches('"').to_string(),
                                "Socks5ProxyPassword" => p_pass = v.trim_matches('"').to_string(),
                                _ => {}
                            }
                        }
                    }
                    *proxy_cfg.lock() = Some((p_addr, p_user, p_pass));
                    wr.write_all(b"250 OK\r\n").await.unwrap();
                } else if cmd.starts_with("SETCONF ") {
                    wr.write_all(b"250 OK\r\n").await.unwrap();
                } else if cmd == "GETINFO net/listeners/socks" {
                    let msg = format!(
                        "250-net/listeners/socks=\"{tor_socks_addr}\"\r\n250 OK\r\n"
                    );
                    wr.write_all(msg.as_bytes()).await.unwrap();
                } else if cmd.starts_with("SIGNAL ") || cmd == "QUIT" {
                    let _ = wr.write_all(b"250 OK\r\n").await;
                    if cmd == "QUIT" {
                        break;
                    }
                }
            }
        });

        // 5. Attach `ExternalTorEngine` and verify full chain:
        //    Caller -> ExternalTorEngine (Tor SOCKS5) -> ProxyBridge -> SystemDialer -> target_listener!
        let mut torrc = HashMap::new();
        torrc.insert("ExitNodes".into(), "{us}".into());
        let engine = ExternalTorEngine::attach_control_port(
            ctrl_addr,
            &torrc,
            Arc::new(SystemDialer::default()),
        )
        .await
        .expect("attach_control_port");

        let cancel = CancelToken::new();
        let mut stream = engine
            .dial_stream(
                &cancel,
                &Socksaddr {
                    host: SocksHost::Ipv4( *target_addr.ip().to_string().parse::<std::net::Ipv4Addr>().as_ref().unwrap() ),
                    port: target_addr.port(),
                },
            )
            .await
            .expect("dial_stream over Tor SOCKS5 + ProxyBridge");

        stream.write_all(b"tor-control-bridge-ok").await.unwrap();
        let mut got = [0u8; 21];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"tor-control-bridge-ok");

        engine.close().await;
        let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    }
}
