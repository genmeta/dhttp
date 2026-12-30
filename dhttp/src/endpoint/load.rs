use std::{io, path::Path, sync::Arc};

use dquic::{
    CertificateDer, PrivateKeyDer,
    ddns::DhttpNameExt,
    qtls::{self, PemObject, UnixTime},
};
use tokio::{fs, io::AsyncReadExt};

use crate::{Endpoint, Error, LocalAuthority, Result, shortcut};

/// Load an endpoint from a local credential profile.
pub trait Load: Sized {
    /// Load a named profile under `DHTTP_HOME` or `~/.dhttp`.
    fn load(name: &str) -> impl Future<Output = Result<Arc<Self>>> + Send;

    /// Load a profile from an explicit directory named after its endpoint.
    fn load_from_path(dir: &Path) -> impl Future<Output = Result<Arc<Self>>> + Send;

    /// Load credentials from `dir` using `name` regardless of the directory name.
    fn load_from_name_and_path(
        name: &str,
        dir: &Path,
    ) -> impl Future<Output = Result<Arc<Self>>> + Send;
}

impl Load for Endpoint {
    async fn load(name: &str) -> Result<Arc<Self>> {
        let name = name
            .full_name()
            .ok_or_else(|| Error::InvalidRequest("invalid endpoint name".into()))?;
        Self::load_from_name_and_path(&name, &shortcut::profile_dir(&name)?).await
    }

    async fn load_from_path(dir: &Path) -> Result<Arc<Self>> {
        let name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(DhttpNameExt::full_name)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid endpoint directory")
            })?;
        Self::load_from_name_and_path(&name, dir).await
    }

    async fn load_from_name_and_path(name: &str, dir: &Path) -> Result<Arc<Self>> {
        let name = name
            .full_name()
            .ok_or_else(|| Error::InvalidRequest("invalid endpoint name".into()))?;
        let ssl = dir.join("ssl");
        let cert = ssl.join("fullchain.crt");
        let key = ssl.join("privkey.pem");
        let staple = ssl.join("stapling.ocsp");
        let invalid = |path: &Path, error: &dyn std::fmt::Display| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {error}", path.display()),
            )
        };
        let chain = CertificateDer::pem_slice_iter(&fs::read(&cert).await?)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| invalid(&cert, &e))?;
        let mut file = fs::File::open(&key).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if file.metadata().await?.permissions().mode() & 0o777 != 0o400 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} must have mode 0400", key.display()),
                )
                .into());
            }
        }
        let mut pem = Vec::new();
        file.read_to_end(&mut pem).await?;
        let key = dquic::load_private_key(
            PrivateKeyDer::from_pem_slice(&pem).map_err(|e| invalid(&key, &e))?,
        )
        .map_err(|e| invalid(&key, &e))?;
        let ocsp = fs::read(&staple).await?;
        LocalAuthority::from_signing_key(
            name.as_str().into(),
            chain.clone(),
            key.clone(),
            ocsp.clone(),
        )?;
        qtls::validate_ocsp(&ocsp, &chain, UnixTime::now()).map_err(|e| invalid(&staple, &e))?;
        Ok(Endpoint::new(&name, chain, key, ocsp))
    }
}
