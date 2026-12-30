use std::{io, path::PathBuf};

use dquic::ddns::{DhttpNameExt, util::DHTTP_SUFFIX};

use crate::Endpoint;

/// Standard profile paths. Looking up a path never creates it.
pub trait Shortcut {
    fn home(&self) -> io::Result<PathBuf>;

    fn ssl(&self) -> io::Result<PathBuf> {
        Ok(self.home()?.join("ssl"))
    }

    fn lib(&self) -> io::Result<PathBuf> {
        Ok(self.home()?.join("lib"))
    }

    fn app(&self) -> io::Result<PathBuf> {
        Ok(self.home()?.join("app"))
    }

    fn log(&self) -> io::Result<PathBuf> {
        Ok(self.home()?.join("log"))
    }
}

impl Shortcut for Endpoint {
    fn home(&self) -> io::Result<PathBuf> {
        let name = self.name().full_name().ok_or(io::ErrorKind::InvalidInput)?;
        profile_dir(&name)
    }
}

pub(crate) fn profile_dir(name: &str) -> io::Result<PathBuf> {
    let root = std::env::var_os("DHTTP_HOME")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|dir| dir.join(".dhttp")))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no DHTTP home directory"))?;
    Ok(root.join(
        name.strip_suffix(DHTTP_SUFFIX)
            .ok_or(io::ErrorKind::InvalidInput)?,
    ))
}
