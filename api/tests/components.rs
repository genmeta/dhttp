//! Exercise private SDK components without adding test modules to production sources.
#![allow(dead_code)]
mod error {
    include!("../src/error.rs");
}
pub use error::{Error, ErrorCode, Result};

mod lifecycle {
    include!("../src/lifecycle.rs");
    mod tests {
        include!("unit/lifecycle.rs");
    }
}
mod stream {
    include!("../src/stream.rs");
    mod tests {
        include!("unit/receive.rs");
    }
}
pub use stream::{BodyReader, UploadBody, UploadWriter, upload_channel};
mod client {
    include!("../src/client.rs");
}
pub use client::Client;
async fn init() -> Result<()> {
    dhttp::init().await.map_err(Into::into)
}
mod server {
    include!("../src/server.rs");
    mod tests {
        include!("unit/server.rs");
    }
}
