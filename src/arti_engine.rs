use std::io::{self, Result as IoResult};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use arti_client::config::{CfgPath, TorClientConfigBuilder};
use arti_client::{BootstrapBehavior, DataStream, TorAddr, TorClient};
use async_trait::async_trait;
use futures::stream;
use sing::{AsyncStream, BoxStream, CancelToken, Dialer, SocksHost, Socksaddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt};
use tor_rtcompat::tls::RustlsProvider;
use tor_rtcompat::tokio::TokioRustlsRuntime;
use tor_rtcompat::{
    CompoundRuntime, NetStreamListener, NetStreamProvider, RealCoarseTimeProvider, StreamOps,
    TcpConnectOptions, TcpListenOptions,
};

use crate::error::BineError;

pub struct SingFuturesStream(Compat<BoxStream>);

impl futures::io::AsyncRead for SingFuturesStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<IoResult<usize>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl futures::io::AsyncWrite for SingFuturesStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<IoResult<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<IoResult<()>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}

impl StreamOps for SingFuturesStream {}

pub struct UnsupportedTcpListener(SocketAddr);

impl NetStreamListener<SocketAddr> for UnsupportedTcpListener {
    type Stream = SingFuturesStream;
    type Incoming = stream::Empty<IoResult<(Self::Stream, SocketAddr)>>;

    fn incoming(self) -> Self::Incoming {
        stream::empty()
    }

    fn local_addr(&self) -> IoResult<SocketAddr> {
        Ok(self.0)
    }
}

#[derive(Clone)]
pub struct SingTcpProvider {
    dialer: Arc<dyn Dialer>,
    cancel: CancelToken,
}

impl std::fmt::Debug for SingTcpProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingTcpProvider").finish()
    }
}

#[async_trait]
impl NetStreamProvider<SocketAddr> for SingTcpProvider {
    type Stream = SingFuturesStream;
    type Listener = UnsupportedTcpListener;
    type ConnectOptions = TcpConnectOptions;
    type ListenOptions = TcpListenOptions;

    async fn connect(
        &self,
        addr: &SocketAddr,
        _options: &Self::ConnectOptions,
    ) -> IoResult<Self::Stream> {
        let stream = self
            .dialer
            .dial_stream(&self.cancel, &Socksaddr::from_socket_addr(*addr))
            .await?;
        Ok(SingFuturesStream(stream.compat()))
    }

    async fn listen(
        &self,
        addr: &SocketAddr,
        _options: &Self::ListenOptions,
    ) -> IoResult<Self::Listener> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("SingTcpProvider client-only runtime cannot listen on {addr}"),
        ))
    }
}

pub type SingArtiRuntime = CompoundRuntime<
    TokioRustlsRuntime,
    TokioRustlsRuntime,
    RealCoarseTimeProvider,
    SingTcpProvider,
    TokioRustlsRuntime,
    RustlsProvider,
    TokioRustlsRuntime,
>;

pub struct ArtiDataStream {
    inner: DataStream,
    remote: Socksaddr,
}

impl AsyncRead for ArtiDataStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ArtiDataStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for ArtiDataStream {
    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.remote.clone())
    }
}

/// Pure-Rust in-process `arti-client` Tor engine routing all guard/relay connections
/// directly through `sing::Dialer` (`rustls` + `ring`, zero C / zero OpenSSL).
pub struct ArtiTorEngine {
    client: Arc<TorClient<SingArtiRuntime>>,
    cancel: CancelToken,
}

impl ArtiTorEngine {
    pub async fn start(
        data_dir: Option<&Path>,
        bridge_lines: &[String],
        dialer: Arc<dyn Dialer>,
        bootstrap_now: bool,
    ) -> Result<Self, BineError> {
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|e| BineError::Arti(format!("missing Tokio runtime: {e}")))?;
        let base_rt = TokioRustlsRuntime::from(handle);
        let cancel = CancelToken::new();
        let runtime: SingArtiRuntime = CompoundRuntime::new(
            base_rt.clone(),
            base_rt.clone(),
            RealCoarseTimeProvider::new(),
            SingTcpProvider {
                dialer,
                cancel: cancel.child(),
            },
            base_rt.clone(),
            RustlsProvider::default(),
            base_rt,
        );

        let mut cfg_builder = TorClientConfigBuilder::default();
        cfg_builder
            .storage()
            .permissions()
            .dangerously_trust_everyone();

        if let Some(dir) = data_dir {
            let state_dir = dir.join("arti_state");
            let cache_dir = dir.join("arti_cache");
            tokio::fs::create_dir_all(&state_dir).await?;
            tokio::fs::create_dir_all(&cache_dir).await?;
            cfg_builder
                .storage()
                .state_dir(CfgPath::new_literal(state_dir))
                .cache_dir(CfgPath::new_literal(cache_dir));
        }

        for line in bridge_lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed = trimmed
                .parse()
                .map_err(|e| BineError::Config(format!("invalid Tor bridge line '{trimmed}': {e}")))?;
            cfg_builder.bridges().bridges().push(parsed);
        }

        let tor_cfg = cfg_builder
            .build()
            .map_err(|e| BineError::Config(format!("build Arti config: {e}")))?;

        let behavior = if bootstrap_now {
            BootstrapBehavior::Manual
        } else {
            BootstrapBehavior::OnDemand
        };

        let client = TorClient::with_runtime(runtime)
            .config(tor_cfg)
            .bootstrap_behavior(behavior)
            .create_unbootstrapped_async()
            .await
            .map_err(|e| BineError::Arti(format!("create Arti TorClient: {e}")))?;

        if bootstrap_now {
            client
                .bootstrap()
                .await
                .map_err(|e| BineError::Arti(format!("bootstrap Arti TorClient: {e}")))?;
        }

        Ok(Self { client, cancel })
    }

    pub async fn bootstrap(&self) -> Result<(), BineError> {
        self.client
            .bootstrap()
            .await
            .map_err(|e| BineError::Arti(format!("Arti bootstrap failed: {e}")))
    }

    pub async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> Result<BoxStream, BineError> {
        let tor_addr = match &destination.host {
            SocksHost::Fqdn(d) => TorAddr::from((d.as_str(), destination.port))
                .map_err(|e| BineError::Config(format!("invalid Tor FQDN {destination}: {e}")))?,
            SocksHost::Ipv4(ip) => TorAddr::dangerously_from((*ip, destination.port))
                .map_err(|e| BineError::Config(format!("invalid Tor IPv4 {destination}: {e}")))?,
            SocksHost::Ipv6(ip) => TorAddr::dangerously_from((*ip, destination.port))
                .map_err(|e| BineError::Config(format!("invalid Tor IPv6 {destination}: {e}")))?,
            SocksHost::Empty => {
                return Err(BineError::Config(
                    "Tor destination address cannot be empty".into(),
                ));
            }
        };

        let connect_fut = self.client.connect(tor_addr);
        let stream = tokio::select! {
            _ = cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled").into()),
            _ = self.cancel.cancelled() => return Err(io::Error::new(io::ErrorKind::BrokenPipe, "Tor engine closed").into()),
            res = connect_fut => res.map_err(|e| BineError::Arti(format!("Tor connect to {destination} failed: {e}")))?,
        };

        Ok(Box::new(ArtiDataStream {
            inner: stream,
            remote: destination.clone(),
        }))
    }

    pub fn close(&self) {
        self.client.set_dormant(arti_client::DormantMode::Soft);
        self.cancel.cancel();
    }
}
