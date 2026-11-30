use std::net::SocketAddr;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use rand::Rng;
use sha2::Sha256;
use sing::BoxStream;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use crate::error::BineError;

type HmacSha256 = Hmac<Sha256>;

pub const STATUS_OK: u16 = 250;
pub const STATUS_OK_UNNECESSARY: u16 = 251;
pub const STATUS_ASYNC_EVENT: u16 = 650;

const SERVER_TO_CONTROLLER_KEY: &[u8] =
    b"Tor safe cookie authentication server-to-controller hash";
const CONTROLLER_TO_SERVER_KEY: &[u8] =
    b"Tor safe cookie authentication controller-to-server hash";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyVal {
    pub key: String,
    pub val: Option<String>,
}

impl KeyVal {
    pub fn new(key: impl Into<String>, val: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            val: Some(val.into()),
        }
    }

    pub fn key_only(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            val: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSeverity {
    Debug,
    Info,
    Notice,
    Warn,
    Err,
}

impl LogSeverity {
    pub fn as_event_code(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Notice => "NOTICE",
            Self::Warn => "WARN",
            Self::Err => "ERR",
        }
    }

    pub fn from_code(s: &str) -> Option<Self> {
        match s {
            "DEBUG" => Some(Self::Debug),
            "INFO" => Some(Self::Info),
            "NOTICE" => Some(Self::Notice),
            "WARN" => Some(Self::Warn),
            "ERR" => Some(Self::Err),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ControlEvent {
    Log { severity: LogSeverity, message: String },
    Other { code: String, raw: String },
}

#[derive(Debug, Clone)]
pub struct ControlResponse {
    pub code: u16,
    pub reply: String,
    pub data: Vec<String>,
    pub raw_lines: Vec<String>,
}

impl ControlResponse {
    pub fn is_ok(&self) -> bool {
        matches!(
            self.code,
            STATUS_OK | STATUS_OK_UNNECESSARY | STATUS_ASYNC_EVENT
        )
    }

    pub fn is_async(&self) -> bool {
        self.code == STATUS_ASYNC_EVENT
    }

    pub fn data_with_reply(&self) -> Vec<String> {
        let mut v = self.data.clone();
        v.push(self.reply.clone());
        v
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProtocolInfo {
    pub auth_methods: Vec<String>,
    pub cookie_file: Option<String>,
    pub tor_version: Option<String>,
}

impl ProtocolInfo {
    pub fn has_auth_method(&self, method: &str) -> bool {
        self.auth_methods.iter().any(|m| m == method)
    }
}

pub fn escape_quoted_if_needed(s: &str) -> String {
    if s.is_empty()
        || s.bytes()
            .any(|b| b == b' ' || b == b'"' || b == b'\\' || b == b'\r' || b == b'\n')
    {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                other => out.push(other),
            }
        }
        out.push('"');
        out
    } else {
        s.to_string()
    }
}

pub fn unescape_quoted_if_needed(s: &str) -> Result<String, BineError> {
    if !s.starts_with('"') {
        return Ok(s.to_string());
    }
    if s.len() < 2 || !s.ends_with('"') {
        return Err(BineError::ControlProtocol(format!(
            "unterminated quoted string: {s}"
        )));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => out.push(other),
                None => {
                    return Err(BineError::ControlProtocol(
                        "trailing backslash in quoted string".into(),
                    ));
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

pub fn compute_safecookie_hashes(
    cookie: &[u8; 32],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let mut s_mac = HmacSha256::new_from_slice(SERVER_TO_CONTROLLER_KEY).expect("HMAC key");
    s_mac.update(cookie);
    s_mac.update(client_nonce);
    s_mac.update(server_nonce);
    let server_hash: [u8; 32] = s_mac.finalize().into_bytes().into();

    let mut c_mac = HmacSha256::new_from_slice(CONTROLLER_TO_SERVER_KEY).expect("HMAC key");
    c_mac.update(cookie);
    c_mac.update(client_nonce);
    c_mac.update(server_nonce);
    let client_hash: [u8; 32] = c_mac.finalize().into_bytes().into();

    (server_hash, client_hash)
}

struct ControlIo {
    reader: BufReader<ReadHalf<BoxStream>>,
    writer: WriteHalf<BoxStream>,
}

/// Pure-Rust Tor ControlPort client (`github.com/cretz/bine/control.Conn` parity).
pub struct ControlConn {
    io: AsyncMutex<ControlIo>,
    protocol_info: Mutex<Option<ProtocolInfo>>,
    authenticated: Mutex<bool>,
    event_senders: Mutex<Vec<mpsc::UnboundedSender<ControlEvent>>>,
}

impl ControlConn {
    pub fn from_stream(stream: BoxStream) -> Arc<Self> {
        let (rd, wr) = tokio::io::split(stream);
        Arc::new(Self {
            io: AsyncMutex::new(ControlIo {
                reader: BufReader::new(rd),
                writer: wr,
            }),
            protocol_info: Mutex::new(None),
            authenticated: Mutex::new(false),
            event_senders: Mutex::new(Vec::new()),
        })
    }

    pub async fn connect_tcp(addr: SocketAddr) -> Result<Arc<Self>, BineError> {
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        Ok(Self::from_stream(Box::new(tcp)))
    }

    pub fn subscribe_events(&self) -> mpsc::UnboundedReceiver<ControlEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.event_senders.lock().push(tx);
        rx
    }

    pub async fn send_request(&self, command: &str) -> Result<ControlResponse, BineError> {
        let mut io = self.io.lock().await;
        io.writer.write_all(command.as_bytes()).await?;
        io.writer.write_all(b"\r\n").await?;
        io.writer.flush().await?;

        loop {
            let resp = Self::read_response_locked(&mut io.reader).await?;
            if resp.is_async() {
                self.dispatch_async_event(&resp);
                continue;
            }
            if !resp.is_ok() {
                return Err(BineError::ControlStatus {
                    code: resp.code,
                    message: resp.reply,
                });
            }
            return Ok(resp);
        }
    }

    async fn read_response_locked(
        reader: &mut BufReader<ReadHalf<BoxStream>>,
    ) -> Result<ControlResponse, BineError> {
        let mut code_opt: Option<u16> = None;
        let mut data = Vec::new();
        let mut raw_lines = Vec::new();

        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(BineError::ControlProtocol("EOF on Tor ControlPort".into()));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.len() < 4 {
                return Err(BineError::ControlProtocol(format!(
                    "truncated control response line: {trimmed}"
                )));
            }
            let parsed_code = trimmed[..3].parse::<u16>().map_err(|_| {
                BineError::ControlProtocol(format!("invalid status code in line: {trimmed}"))
            })?;
            if let Some(expected) = code_opt {
                if parsed_code != expected {
                    return Err(BineError::ControlProtocol(format!(
                        "status code changed mid-response: {parsed_code} != {expected}"
                    )));
                }
            } else {
                code_opt = Some(parsed_code);
            }

            raw_lines.push(trimmed.to_string());
            let sep = trimmed.as_bytes()[3];
            let rest = &trimmed[4..];
            match sep {
                b' ' => {
                    return Ok(ControlResponse {
                        code: parsed_code,
                        reply: rest.to_string(),
                        data,
                        raw_lines,
                    });
                }
                b'-' => {
                    data.push(rest.to_string());
                }
                b'+' => {
                    let mut dot_lines = Vec::new();
                    loop {
                        let mut dline = String::new();
                        let dn = reader.read_line(&mut dline).await?;
                        if dn == 0 {
                            return Err(BineError::ControlProtocol(
                                "EOF inside dot-encoded ControlPort block".into(),
                            ));
                        }
                        let dt = dline.trim_end_matches(['\r', '\n']);
                        if dt == "." {
                            raw_lines.push(".".into());
                            break;
                        }
                        let unescaped = dt.strip_prefix('.').unwrap_or(dt);
                        raw_lines.push(unescaped.to_string());
                        dot_lines.push(unescaped.to_string());
                    }
                    let joined = dot_lines.join("\n");
                    data.push(format!("{rest}\r\n{joined}"));
                }
                other => {
                    return Err(BineError::ControlProtocol(format!(
                        "invalid ControlPort separator '{}'",
                        other as char
                    )));
                }
            }
        }
    }

    fn dispatch_async_event(&self, resp: &ControlResponse) {
        let first = resp.data.first().unwrap_or(&resp.reply);
        let (code, body) = first.split_once(' ').unwrap_or((first.as_str(), ""));
        let event = if let Some(sev) = LogSeverity::from_code(code) {
            ControlEvent::Log {
                severity: sev,
                message: body.to_string(),
            }
        } else {
            ControlEvent::Other {
                code: code.to_string(),
                raw: first.clone(),
            }
        };
        self.event_senders
            .lock()
            .retain(|tx| tx.send(event.clone()).is_ok());
    }

    pub async fn protocol_info(&self) -> Result<ProtocolInfo, BineError> {
        if let Some(cached) = self.protocol_info.lock().clone() {
            return Ok(cached);
        }
        let resp = self.send_request("PROTOCOLINFO").await?;
        let mut info = ProtocolInfo::default();
        for piece in &resp.data {
            let Some((k, v)) = piece.split_once(' ') else {
                continue;
            };
            match k {
                "PROTOCOLINFO" => {
                    if v != "1" {
                        return Err(BineError::ControlProtocol(format!(
                            "unsupported PROTOCOLINFO version: {v}"
                        )));
                    }
                }
                "AUTH" => {
                    let (methods_part, cookie_part) = v.split_once(' ').unwrap_or((v, ""));
                    if let Some(mstr) = methods_part.strip_prefix("METHODS=") {
                        info.auth_methods = mstr.split(',').map(ToString::to_string).collect();
                    }
                    if let Some(cfile) = cookie_part.strip_prefix("COOKIEFILE=")
                        && let Ok(path) = unescape_quoted_if_needed(cfile)
                    {
                        info.cookie_file = Some(path);
                    }
                }
                "VERSION" => {
                    let ver_token = v.split_whitespace().next().unwrap_or("");
                    if let Some(ver) = ver_token.strip_prefix("Tor=")
                        && let Ok(parsed) = unescape_quoted_if_needed(ver)
                    {
                        info.tor_version = Some(parsed);
                    }
                }
                _ => {}
            }
        }
        *self.protocol_info.lock() = Some(info.clone());
        Ok(info)
    }

    pub async fn authenticate(&self, password: Option<&str>) -> Result<(), BineError> {
        if *self.authenticated.lock() {
            return Ok(());
        }
        let pi = self.protocol_info().await?;
        let auth_bytes: Vec<u8> = if pi.has_auth_method("NULL") {
            Vec::new()
        } else if pi.has_auth_method("SAFECOOKIE") {
            let cookie_path = pi.cookie_file.ok_or_else(|| {
                BineError::ControlProtocol("SAFECOOKIE advertised without COOKIEFILE".into())
            })?;
            let raw_cookie = tokio::fs::read(&cookie_path).await?;
            if raw_cookie.len() != 32 {
                return Err(BineError::ControlProtocol(format!(
                    "invalid Tor cookie length {}, want 32",
                    raw_cookie.len()
                )));
            }
            let mut cookie = [0u8; 32];
            cookie.copy_from_slice(&raw_cookie);
            let mut client_nonce = [0u8; 32];
            rand::thread_rng().fill(&mut client_nonce);

            let cmd = format!(
                "AUTHCHALLENGE SAFECOOKIE {}",
                hex::encode(client_nonce)
            );
            let resp = self.send_request(&cmd).await?;
            let parts: Vec<&str> = resp.reply.split(' ').collect();
            if parts.len() != 3
                || !parts[1].starts_with("SERVERHASH=")
                || !parts[2].starts_with("SERVERNONCE=")
            {
                return Err(BineError::ControlProtocol(format!(
                    "invalid AUTHCHALLENGE reply: {}",
                    resp.reply
                )));
            }
            let server_hash_vec = hex::decode(&parts[1][11..])
                .map_err(|e| BineError::ControlProtocol(format!("decode SERVERHASH: {e}")))?;
            let server_nonce_vec = hex::decode(&parts[2][12..])
                .map_err(|e| BineError::ControlProtocol(format!("decode SERVERNONCE: {e}")))?;
            if server_hash_vec.len() != 32 || server_nonce_vec.len() != 32 {
                return Err(BineError::ControlProtocol(
                    "invalid SERVERHASH/SERVERNONCE length".into(),
                ));
            }
            let mut server_nonce = [0u8; 32];
            server_nonce.copy_from_slice(&server_nonce_vec);
            let (expected_server_hash, client_hash) =
                compute_safecookie_hashes(&cookie, &client_nonce, &server_nonce);
            if server_hash_vec
                .as_slice()
                .ct_eq(&expected_server_hash)
                .unwrap_u8()
                == 0
            {
                return Err(BineError::ControlProtocol(
                    "SAFECOOKIE SERVERHASH verification failed".into(),
                ));
            }
            client_hash.to_vec()
        } else if pi.has_auth_method("HASHEDPASSWORD") {
            let pw = password.filter(|p| !p.is_empty()).ok_or_else(|| {
                BineError::ControlProtocol("HASHEDPASSWORD requires non-empty password".into())
            })?;
            pw.as_bytes().to_vec()
        } else {
            return Err(BineError::ControlProtocol(
                "no supported Tor ControlPort authentication methods".into(),
            ));
        };

        let auth_cmd = if auth_bytes.is_empty() {
            "AUTHENTICATE".to_string()
        } else {
            format!("AUTHENTICATE {}", hex::encode(auth_bytes))
        };
        self.send_request(&auth_cmd).await?;
        *self.authenticated.lock() = true;
        Ok(())
    }

    pub async fn set_conf(&self, entries: &[KeyVal]) -> Result<(), BineError> {
        self.send_conf_cmd("SETCONF", entries).await
    }

    pub async fn reset_conf(&self, entries: &[KeyVal]) -> Result<(), BineError> {
        self.send_conf_cmd("RESETCONF", entries).await
    }

    async fn send_conf_cmd(&self, verb: &str, entries: &[KeyVal]) -> Result<(), BineError> {
        let mut cmd = String::from(verb);
        for e in entries {
            cmd.push(' ');
            cmd.push_str(&e.key);
            if let Some(v) = &e.val {
                cmd.push('=');
                cmd.push_str(&escape_quoted_if_needed(v));
            }
        }
        self.send_request(&cmd).await?;
        Ok(())
    }

    pub async fn get_info(&self, keys: &[&str]) -> Result<Vec<KeyVal>, BineError> {
        let cmd = format!("GETINFO {}", keys.join(" "));
        let resp = self.send_request(&cmd).await?;
        let mut out = Vec::with_capacity(resp.data.len());
        for item in &resp.data {
            let (k, raw_v) = item.split_once('=').unwrap_or((item.as_str(), ""));
            let parsed = unescape_quoted_if_needed(raw_v)?;
            out.push(KeyVal::new(k, parsed));
        }
        Ok(out)
    }

    pub async fn set_events(&self, codes: &[&str]) -> Result<(), BineError> {
        let cmd = if codes.is_empty() {
            "SETEVENTS".to_string()
        } else {
            format!("SETEVENTS {}", codes.join(" "))
        };
        self.send_request(&cmd).await?;
        Ok(())
    }

    pub async fn enable_network(&self, enable: bool) -> Result<(), BineError> {
        let val = if enable { "0" } else { "1" };
        self.set_conf(&[KeyVal::new("DisableNetwork", val)]).await
    }

    pub async fn signal(&self, sig: &str) -> Result<(), BineError> {
        self.send_request(&format!("SIGNAL {sig}")).await?;
        Ok(())
    }

    pub async fn quit(&self) {
        let _ = self.send_request("QUIT").await;
    }
}
