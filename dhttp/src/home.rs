//! Standard DHTTP identity directories and on-disk credentials.
use std::{
    io,
    path::{Path, PathBuf},
};

use dhttp_identity::{identity::Identity, name::DhttpName};
use qtls::{CertificateDer, PemObject, PrivateKeyDer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeScope {
    User,
    Global,
}

#[derive(Clone, Debug)]
pub struct IdentityHome(PathBuf);

impl IdentityHome {
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }

    pub fn for_user_home_dir(path: impl AsRef<Path>) -> Self {
        Self(path.as_ref().join(".dhttp"))
    }

    pub fn load(scope: HomeScope) -> io::Result<Self> {
        let path = match scope {
            HomeScope::User => std::env::var_os("DHTTP_HOME")
                .map(PathBuf::from)
                .or_else(|| dirs::home_dir().map(|path| path.join(".dhttp"))),
            HomeScope::Global => std::env::var_os("DHTTP_GLOBAL_HOME")
                .map(PathBuf::from)
                .or_else(|| option_env!("DHTTP_GLOBAL_HOME").map(PathBuf::from))
                .or_else(|| {
                    cfg!(any(target_os = "linux", target_os = "macos")).then(|| "/etc/dhttp".into())
                }),
        };
        path.map(Self).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "identity home is not configured")
        })
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }

    pub fn join(&self, path: impl AsRef<Path>) -> PathBuf {
        self.0.join(path)
    }

    pub fn identity_profile(&self, name: &str) -> io::Result<IdentityProfile> {
        let name = normalize_profile_name(name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid identity name"))?;
        let path = self.join(name.strip_suffix(DhttpName::SUFFIX).unwrap());
        Ok(IdentityProfile { path, name })
    }

    pub fn discover_identity_profiles(&self) -> io::Result<Vec<IdentityProfile>> {
        if !self.0.symlink_metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "identity home is not a directory",
            ));
        }
        let mut profiles = Vec::new();
        for entry in self.0.read_dir()? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && let Ok(profile) = IdentityProfile::try_from(entry.path())
                && entry.file_name() == profile.name.strip_suffix(DhttpName::SUFFIX).unwrap()
                && profile
                    .ssl_dir()
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.is_dir())
            {
                profiles.push(profile);
            }
        }
        profiles.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(profiles)
    }
}

impl AsRef<Path> for IdentityHome {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

/// Normalize a concrete DHTTP identity used for authorization and routing.
pub fn normalize_identity_name(input: &str) -> Option<String> {
    let input = input.trim().to_ascii_lowercase();
    if input.contains(['*', '_']) {
        return None;
    }
    DhttpName::try_from(input)
        .ok()
        .map(|name| name.as_full().to_owned())
}

/// Normalize a profile name, including an optional wildcard label.
pub fn normalize_profile_name(input: &str) -> Option<String> {
    match input.trim().strip_prefix("*.") {
        Some(rest) => normalize_identity_name(rest).map(|name| format!("*.{name}")),
        None => normalize_identity_name(input),
    }
}

#[derive(Clone, Debug)]
pub struct IdentityProfile {
    path: PathBuf,
    name: String,
}

impl TryFrom<PathBuf> for IdentityProfile {
    type Error = io::Error;

    fn try_from(path: PathBuf) -> io::Result<Self> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(normalize_profile_name)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid identity profile {}", path.display()),
                )
            })?;
        Ok(Self { path, name })
    }
}

impl TryFrom<&Path> for IdentityProfile {
    type Error = io::Error;

    fn try_from(path: &Path) -> io::Result<Self> {
        Self::try_from(path.to_path_buf())
    }
}

impl IdentityProfile {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, path: impl AsRef<Path>) -> PathBuf {
        self.path.join(path)
    }

    pub fn ssl_dir(&self) -> PathBuf {
        self.join("ssl")
    }

    pub fn cert_path(&self) -> PathBuf {
        self.ssl_dir().join("fullchain.crt")
    }

    pub fn key_path(&self) -> PathBuf {
        self.ssl_dir().join("privkey.pem")
    }

    pub fn ocsp_path(&self) -> PathBuf {
        self.ssl_dir().join("stapling.ocsp")
    }

    pub async fn load_certificates(&self) -> io::Result<Vec<CertificateDer<'static>>> {
        let pem = tokio::fs::read(self.cert_path()).await?;
        let chain = CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        if chain.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "certificate chain is empty",
            ));
        }
        Ok(chain)
    }

    pub async fn load_private_key(&self) -> io::Result<PrivateKeyDer<'static>> {
        let path = self.key_path();
        let file = tokio::fs::File::open(&path).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if file.metadata().await?.permissions().mode() & 0o777 != 0o400 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("private key {} must have mode 0400", path.display()),
                ));
            }
        }
        use tokio::io::AsyncReadExt;
        let mut pem = Vec::new();
        let mut file = file;
        file.read_to_end(&mut pem).await?;
        PrivateKeyDer::from_pem_slice(&pem).map_err(io::Error::other)
    }

    pub async fn load_ocsp(&self) -> io::Result<Vec<u8>> {
        let bytes = tokio::fs::read(self.ocsp_path()).await?;
        if bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "OCSP staple is empty",
            ));
        }
        Ok(bytes)
    }

    pub async fn load_identity(&self) -> io::Result<Identity> {
        let name = DhttpName::try_from(self.name.clone()).map_err(io::Error::other)?;
        Ok(Identity::new(
            name.into_name(),
            self.load_certificates().await?,
            self.load_private_key().await?,
        ))
    }

    pub fn endpoint_with_credentials(
        &self,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        ocsp: Vec<u8>,
    ) -> crate::Result<crate::Endpoint> {
        if self.name.starts_with("*.") {
            return Err(crate::Error::InvalidRequest(
                "wildcard profiles cannot act as named endpoints".into(),
            ));
        }
        let identity = qbase::endpoint::Endpoint::new(self.name(), certs, key, ocsp)
            .map_err(io::Error::other)?;
        Ok(identity.into())
    }

    pub async fn load_endpoint(&self) -> crate::Result<crate::Endpoint> {
        self.endpoint_with_credentials(
            self.load_certificates().await?,
            self.load_private_key().await?,
            self.load_ocsp().await?,
        )
    }

    /// Load the endpoint, obtaining a new staple when no valid cache is available.
    pub async fn load_endpoint_with_ocsp(
        &self,
        extra_roots_der: &[&[u8]],
    ) -> crate::Result<crate::Endpoint> {
        if self.name.starts_with("*.") {
            return Err(crate::Error::InvalidRequest(
                "wildcard profiles cannot act as named endpoints".into(),
            ));
        }
        let certs = self.load_certificates().await?;
        let key = self.load_private_key().await?;
        match self.load_ocsp().await {
            Ok(staple) if qtls::validate_ocsp(&staple, &certs, qtls::UnixTime::now()).is_ok() => {
                return self.endpoint_with_credentials(certs, key, staple);
            }
            Err(error)
                if !matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) =>
            {
                return Err(error.into());
            }
            _ => {}
        }
        let staple = crate::ocsp::fetch_with_roots(&certs, extra_roots_der).await?;
        let endpoint = self.endpoint_with_credentials(certs, key, staple.clone())?;
        crate::ocsp::cache_atomic(self, &staple)?;
        Ok(endpoint)
    }
}

#[cfg(test)]
#[path = "../tests/unit/home.rs"]
mod tests;
