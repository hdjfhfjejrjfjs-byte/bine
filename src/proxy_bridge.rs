use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use rand::Rng;
use sing::{CancelToken, Dialer, SocksHost, Socksaddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::error::BineError;

/// Ephemeral authenticated localhost SOCKS5 bridge (`common/proxybridge` equivalent)
/// allowing an external `tor` process to route its outbound connections through a `sing::Dialer`.
pub struct ProxyBridge {
    addr: SocketAddr,
    username: String,
    password: String,
    cancel: CancelToken,
}

impl ProxyBridge {
    pub async fn start(dialer: Arc<dyn Dialer>) -> Result<Self, BineError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut rng = rand::thread_rng();
        let mut u_bytes = [0u8; 12];
        let mut p_bytes = [0u8; 16];
        rng.fill(&mut u_bytes);
        rng.fill(&mut p_bytes);
        let username = hex::encode(u_bytes);
        let password = hex::encode(p_bytes);
        let cancel = CancelToken::new();

        let u_expected = username.clone();
        let p_expected = password.clone();
        let c_tok = cancel.child();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = c_tok.cancelled() => break,
                    acc = listener.accept() => {
                        let Ok((stream, _)) = acc else { break; };
                        let d = dialer.clone();
                        let u = u_expected.clone();
                        let p = p_expected.clone();
                        let child = c_tok.child();
                        tokio::spawn(async move {
                            let _ = Self::serve_client(stream, d, &u, &p, &child).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            username,
            password,
            cancel,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }

    async fn serve_client(
        mut client: TcpStream,
        dialer: Arc<dyn Dialer>,
        expected_user: &str,
        expected_pass: &str,
        cancel: &CancelToken,
    ) -> Result<(), BineError> {
        let ver = client.read_u8().await?;
        if ver != 0x05 {
            return Ok(());
        }
        let nmethods = usize::from(client.read_u8().await?);
        let mut methods = vec![0u8; nmethods];
        client.read_exact(&mut methods).await?;
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xFF]).await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x02]).await?;

        let auth_ver = client.read_u8().await?;
        if auth_ver != 0x01 {
            return Ok(());
        }
        let ulen = usize::from(client.read_u8().await?);
        let mut ubuf = vec![0u8; ulen];
        client.read_exact(&mut ubuf).await?;
        let plen = usize::from(client.read_u8().await?);
        let mut pbuf = vec![0u8; plen];
        client.read_exact(&mut pbuf).await?;
        if ubuf != expected_user.as_bytes() || pbuf != expected_pass.as_bytes() {
            client.write_all(&[0x01, 0x01]).await?;
            return Ok(());
        }
        client.write_all(&[0x01, 0x00]).await?;

        let mut req_hdr = [0u8; 4];
        client.read_exact(&mut req_hdr).await?;
        if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
            client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
        let dst = match req_hdr[3] {
            0x01 => {
                let mut b = [0u8; 6];
                client.read_exact(&mut b).await?;
                Socksaddr::from_ipv4(
                    Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                    u16::from_be_bytes([b[4], b[5]]),
                )
            }
            0x04 => {
                let mut b = [0u8; 18];
                client.read_exact(&mut b).await?;
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&b[..16]);
                Socksaddr::from_ipv6(Ipv6Addr::from(ip), u16::from_be_bytes([b[16], b[17]]))
            }
            0x03 => {
                let dlen = usize::from(client.read_u8().await?);
                let mut b = vec![0u8; dlen + 2];
                client.read_exact(&mut b).await?;
                let host = String::from_utf8_lossy(&b[..dlen]).to_string();
                let port = u16::from_be_bytes([b[dlen], b[dlen + 1]]);
                Socksaddr {
                    host: SocksHost::Fqdn(host),
                    port,
                }
            }
            _ => {
                client
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Ok(());
            }
        };

        match dialer.dial_stream(cancel, &dst).await {
            Ok(mut upstream) => {
                client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(_) => {
                let _ = client
                    .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
            }
        }
        Ok(())
    }
}

impl Drop for ProxyBridge {
    fn drop(&mut self) {
        self.close();
    }
}
