use dquic::qtls;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("call dhttp::init first")]
    NetworkNotInitialized,
    #[error("dhttp has shut down")]
    Stopped,
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Tls(#[from] qtls::TlsConfigError),
    #[error(transparent)]
    Identity(#[from] qtls::InvalidLocalAuthority),
    #[error(transparent)]
    Quic(#[from] dquic::Error),
    #[error(transparent)]
    Http3(#[from] h3x::H3Error),
}
