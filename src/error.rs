use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BineError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("Tor control protocol error: {0}")]
    ControlProtocol(String),
    #[error("Tor control status {code}: {message}")]
    ControlStatus { code: u16, message: String },
    #[error("Tor configuration error: {0}")]
    Config(String),
    #[error("Arti Tor engine error: {0}")]
    Arti(String),
}

impl From<BineError> for io::Error {
    fn from(err: BineError) -> Self {
        match err {
            BineError::Io(e) => e,
            BineError::ControlProtocol(m) => io::Error::new(io::ErrorKind::InvalidData, m),
            BineError::ControlStatus { code, message } => {
                io::Error::other(format!("tor control {code}: {message}"))
            }
            BineError::Config(m) => io::Error::new(io::ErrorKind::InvalidInput, m),
            BineError::Arti(m) => io::Error::other(m),
        }
    }
}
