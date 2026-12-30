use std::sync::Arc;

use super::{ArcH3Endpoint, Router, router::server_method};
use crate::{Endpoint, Method, Read, Request, Response, Result, Scopes, Write};

/// Register HTTP handlers and start listening for incoming connections.
/// When both traits are in scope, use `AsServer::get(&ep, path, handle)`
/// or `AsClient::get(&ep, url)`.
pub trait AsServer {
    /// Start or update the QUIC listener without changing the routes.
    /// Scopes apply to incoming QUIC connections.
    /// Peers on outbound connections can already call registered HTTP routes.
    fn listen(&self, scopes: impl Into<Scopes> + Send) -> impl Future<Output = Result<()>> + Send;

    /// Replace all routes without starting or changing the listener.
    /// Existing connections use the new routes on their next request.
    fn serve(&self, router: Router);

    /// Register or replace a handler for this method. The longest matching path
    /// wins at a segment boundary. `/` matches last. No match returns 404.
    fn route<F, Fut>(&self, method: Method, api: &str, handle: F) -> Result<()>
    where
        F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = h3x::Result<()>> + Send + 'static;

    server_method!(get, GET);
    server_method!(head, HEAD);
    server_method!(put, PUT);
    server_method!(post, POST);
    server_method!(delete, DELETE);
    server_method!(patch, PATCH);
    server_method!(options, OPTIONS);
    server_method!(trace, TRACE);
    server_method!(query, QUERY);
}

impl AsServer for Arc<Endpoint> {
    async fn listen(&self, scopes: impl Into<Scopes> + Send) -> Result<()> {
        ArcH3Endpoint::from(self.clone()).listen(scopes)
    }

    fn serve(&self, mut router: Router) {
        let endpoint = ArcH3Endpoint::from(self.clone());
        std::mem::swap(&mut endpoint.0.write().unwrap().router, &mut router);
    }

    fn route<F, Fut>(&self, method: Method, api: &str, handle: F) -> Result<()>
    where
        F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = h3x::Result<()>> + Send + 'static,
    {
        let endpoint = ArcH3Endpoint::from(self.clone());
        let previous = endpoint
            .0
            .write()
            .unwrap()
            .router
            .insert(method, api, handle)?;
        drop(previous);
        Ok(())
    }
}
