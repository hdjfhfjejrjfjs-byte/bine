use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use sing::{BoxStream, CancelToken, Dialer, SocksHost, Socksaddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

use crate::control::{ControlConn, KeyVal};
use crate::error::BineError;
use crate::proxy_bridge::ProxyBridge;

/// Pure-Rust external `tor` process + Tor ControlPort controller (`cretz/bine/tor.Tor` parity).
pub struct ExternalTorEngine {
    control: Arc<ControlConn>,
    socks_addr: SocketAddr,
    bridge: ProxyBridge,
    child: Mutex<Option<Child>>,
    cleanup_dir: Option<PathBuf>,
}

impl ExternalTorEngine {
    pub async fn start(
        exe_path: &str,
        extra_args: &[String],
        data_dir: Option<&Path>,
        temp_base: Option<&Path>,
        torrc_options: &HashMap<String, String>,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Self, BineError> {
        let (work_dir, cleanup_dir) = if let Some(d) = data_dir {
            tokio::fs::create_dir_all(d).await?;
            (d.to_path_buf(), None)
        } else {
            let base = temp_base
                .map(Path::to_path_buf)
                .unwrap_or_else(std::env::temp_dir);
            tokio::fs::create_dir_all(&base).await?;
            let unique = base.join(format!("bine-tor-{}", rand::random::<u64>()));
            tokio::fs::create_dir_all(&unique).await?;
            (unique.clone(), Some(unique))
        };

        let torrc_path = work_dir.join("torrc");
        if tokio::fs::metadata(&torrc_path).await.is_err() {
            tokio::fs::write(&torrc_path, b"").await?;
        }
        let control_port_file = work_dir.join("control_port");
        let _ = tokio::fs::remove_file(&control_port_file).await;
        let cookie_file = work_dir.join("control_auth_cookie");

        let mut cmd = Command::new(exe_path);
        cmd.arg("-f")
            .arg(&torrc_path)
            .arg("--DataDirectory")
            .arg(&work_dir)
            .arg("--ControlPort")
            .arg("auto")
            .arg("--ControlPortWriteToFile")
            .arg(&control_port_file)
            .arg("--CookieAuthentication")
            .arg("1")
            .arg("--CookieAuthFile")
            .arg(&cookie_file)
            .arg("--SocksPort")
            .arg("auto")
            .arg("--DisableNetwork")
            .arg("1")
            .arg("--hush");

        let geoip = work_dir.join("geoip");
        if tokio::fs::metadata(&geoip).await.is_ok()
            && !extra_args.iter().any(|a| a == "--GeoIPFile")
        {
            cmd.arg("--GeoIPFile").arg(&geoip);
        }
        let geoip6 = work_dir.join("geoip6");
        if tokio::fs::metadata(&geoip6).await.is_ok()
            && !extra_args.iter().any(|a| a == "--GeoIPv6File")
        {
            cmd.arg("--GeoIPv6File").arg(&geoip6);
        }
        for arg in extra_args {
            cmd.arg(arg);
        }
        cmd.kill_on_drop(true);
        let child = cmd.spawn()?;

        let control_addr = Self::wait_for_control_port_file(&control_port_file).await?;
        let control = ControlConn::connect_tcp(control_addr).await?;
        Self::configure_over_control(
            control,
            Some(child),
            cleanup_dir,
            torrc_options,
            dialer,
        )
        .await
    }

    /// Attaches to an already-listening Tor ControlPort (used by tests and external daemons).
    pub async fn attach_control_port(
        control_addr: SocketAddr,
        torrc_options: &HashMap<String, String>,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Self, BineError> {
        let control = ControlConn::connect_tcp(control_addr).await?;
        Self::configure_over_control(control, None, None, torrc_options, dialer).await
    }

    async fn configure_over_control(
        control: Arc<ControlConn>,
        child: Option<Child>,
        cleanup_dir: Option<PathBuf>,
        torrc_options: &HashMap<String, String>,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Self, BineError> {
        control.authenticate(None).await?;
        control
            .set_events(&["DEBUG", "INFO", "NOTICE", "WARN", "ERR"])
            .await?;

        let bridge = ProxyBridge::start(dialer).await?;
        control
            .reset_conf(&[
                KeyVal::new("Socks5Proxy", bridge.addr().to_string()),
                KeyVal::new("Socks5ProxyUsername", bridge.username()),
                KeyVal::new("Socks5ProxyPassword", bridge.password()),
            ])
            .await?;

        for (k, v) in torrc_options {
            if matches!(
                k.as_str(),
                "Socks5Proxy" | "Socks5ProxyUsername" | "Socks5ProxyPassword"
            ) {
                continue;
            }
            control.set_conf(&[KeyVal::new(k, v)]).await?;
        }

        control.enable_network(true).await?;
        let info = control.get_info(&["net/listeners/socks"]).await?;
        let socks_str = info
            .iter()
            .find(|kv| kv.key == "net/listeners/socks")
            .and_then(|kv| kv.val.as_deref())
            .and_then(|v| v.split_whitespace().next())
            .map(|s| s.trim_matches('"'))
            .ok_or_else(|| {
                BineError::ControlProtocol("missing net/listeners/socks from Tor".into())
            })?;
        let socks_addr: SocketAddr = socks_str.parse().map_err(|e| {
            BineError::ControlProtocol(format!("invalid Tor SOCKS5 listener '{socks_str}': {e}"))
        })?;

        Ok(Self {
            control,
            socks_addr,
            bridge,
            child: Mutex::new(child),
            cleanup_dir,
        })
    }

    async fn wait_for_control_port_file(path: &Path) -> Result<SocketAddr, BineError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(text) = tokio::fs::read_to_string(path).await {
                for line in text.lines() {
                    if let Some(addr_str) = line.trim().strip_prefix("PORT=")
                        && let Ok(sa) = addr_str.trim().parse::<SocketAddr>()
                    {
                        return Ok(sa);
                    }
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(BineError::ControlProtocol(format!(
                    "timed out waiting for Tor ControlPort file {}",
                    path.display()
                )));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn control(&self) -> &Arc<ControlConn> {
        &self.control
    }

    pub fn socks_addr(&self) -> SocketAddr {
        self.socks_addr
    }

    pub async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> Result<BoxStream, BineError> {
        let connect_fut = async {
            let mut tcp = TcpStream::connect(self.socks_addr).await?;
            let _ = tcp.set_nodelay(true);
            tcp.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut method_resp = [0u8; 2];
            tcp.read_exact(&mut method_resp).await?;
            if method_resp != [0x05, 0x00] {
                return Err(BineError::ControlProtocol(
                    "Tor SOCKS5 rejected no-auth greeting".into(),
                ));
            }

            let mut req = Vec::with_capacity(32);
            req.extend_from_slice(&[0x05, 0x01, 0x00]);
            match &destination.host {
                SocksHost::Ipv4(ip) => {
                    req.push(0x01);
                    req.extend_from_slice(&ip.octets());
                }
                SocksHost::Ipv6(ip) => {
                    req.push(0x04);
                    req.extend_from_slice(&ip.octets());
                }
                SocksHost::Fqdn(domain) => {
                    let b = domain.as_bytes();
                    if b.is_empty() || b.len() > 255 {
                        return Err(BineError::Config("invalid FQDN length".into()));
                    }
                    req.push(0x03);
                    req.push(b.len() as u8);
                    req.extend_from_slice(b);
                }
                SocksHost::Empty => {
                    return Err(BineError::Config("empty Tor destination".into()));
                }
            }
            req.extend_from_slice(&destination.port.to_be_bytes());
            tcp.write_all(&req).await?;

            let mut hdr = [0u8; 4];
            tcp.read_exact(&mut hdr).await?;
            if hdr[0] != 0x05 || hdr[1] != 0x00 {
                return Err(BineError::ControlProtocol(format!(
                    "Tor SOCKS5 connect failed with reply 0x{:02x}",
                    hdr[1]
                )));
            }
            match hdr[3] {
                0x01 => {
                    let mut skip = [0u8; 6];
                    tcp.read_exact(&mut skip).await?;
                }
                0x04 => {
                    let mut skip = [0u8; 18];
                    tcp.read_exact(&mut skip).await?;
                }
                0x03 => {
                    let l = usize::from(tcp.read_u8().await?);
                    let mut skip = vec![0u8; l + 2];
                    tcp.read_exact(&mut skip).await?;
                }
                _ => {
                    return Err(BineError::ControlProtocol(
                        "invalid ATYP in Tor SOCKS5 reply".into(),
                    ));
                }
            }
            Ok::<BoxStream, BineError>(Box::new(tcp))
        };

        tokio::select! {
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled").into()),
            res = connect_fut => res,
        }
    }

    pub async fn close(&self) {
        let _ = self.control.signal("SHUTDOWN").await;
        self.control.quit().await;
        self.bridge.close();
        let child_opt = self.child.lock().take();
        if let Some(mut c) = child_opt {
            let _ = c.kill().await;
        }
        if let Some(dir) = &self.cleanup_dir {
            let _ = tokio::fs::remove_dir_all(dir).await;
        }
    }
}
