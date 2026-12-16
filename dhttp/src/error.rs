use std::sync::Arc;

pub type Result<T> = std::result::Result<T, Error>;

/// DHTTP error categories retaining their original source errors.
#[derive(Clone, Debug, derive_more::Display, derive_more::From)]
pub enum Error {
    #[display("invalid request: {_0}")]
    InvalidRequest(String),
    #[display("remote identity changed")]
    RemoteIdentityChanged,
    #[display("already listening: {_0}")]
    AlreadyListening(String),
    #[display("network is not initialized")]
    NetworkNotInitialized,
    #[display("TLS configuration: {_0}")]
    #[from(qtls::TlsConfigError)]
    Tls(Arc<qtls::TlsConfigError>),
    #[display("HTTP/3: {_0}")]
    #[from(h3x::Error)]
    Http3(Arc<h3x::Error>),
    #[display("QUIC: {_0}")]
    #[from(qconn::Error)]
    Quic(Arc<qconn::Error>),
    #[display("I/O: {_0}")]
    Io(Arc<std::io::Error>),
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tls(source) => Some(source.as_ref()),
            Self::Http3(source) => Some(source.as_ref()),
            Self::Quic(source) => Some(source.as_ref()),
            Self::Io(source) => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl Error {
    fn recover(source: &(dyn std::error::Error + 'static)) -> Option<Self> {
        if let Some(error) = source.downcast_ref::<Self>() {
            return Some(error.clone());
        }
        if let Some(error) = source.downcast_ref::<h3x::Error>() {
            return Some(error.clone().into());
        }
        if let Some(error) = source.downcast_ref::<qconn::Error>() {
            return Some(error.clone().into());
        }
        source
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .and_then(|inner| Self::recover(inner))
    }
}

impl From<std::io::Error> for Error {
    fn from(source: std::io::Error) -> Self {
        Self::recover(&source).unwrap_or_else(|| Self::Io(Arc::new(source)))
    }
}

impl From<crate::BoxError> for Error {
    fn from(source: crate::BoxError) -> Self {
        Self::recover(source.as_ref())
            .unwrap_or_else(|| Self::Io(Arc::new(std::io::Error::other(source))))
    }
}

#[cfg(test)]
#[path = "../tests/unit/error.rs"]
mod tests;
