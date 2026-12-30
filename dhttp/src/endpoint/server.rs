use std::sync::Arc;

use super::ArcH3Endpoint;
use crate::{Endpoint, Error, Method, Read, Request, Response, Result, Scopes, Write};

macro_rules! server_method {
    ($name:ident, $method:ident) => {
        fn $name<F, Fut>(&self, api: &str, handle: F) -> Result<()>
        where
            F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = h3x::Result<()>> + Send + 'static,
        {
            self.route(Method::$method, api, handle)
        }
    };
}

/// Register HTTP handlers and start listening for incoming connections.
/// When both action traits are in scope, use `ServerAction::get(&ep, path, handle)`
/// or `ClientAction::get(&ep, url)`.
pub trait ServerAction {
    /// Start or replace the listener. Scopes apply to incoming QUIC connections.
    /// Peers on outbound connections can already call registered HTTP routes.
    fn listen(&self, scopes: impl Into<Scopes> + Send) -> impl Future<Output = Result<()>> + Send;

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

impl ServerAction for Arc<Endpoint> {
    async fn listen(&self, scopes: impl Into<Scopes> + Send) -> Result<()> {
        ArcH3Endpoint::from(self.clone()).listen(scopes)
    }

    fn route<F, Fut>(&self, method: Method, api: &str, handle: F) -> Result<()>
    where
        F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = h3x::Result<()>> + Send + 'static,
    {
        if !api
            .parse::<http::uri::PathAndQuery>()
            .is_ok_and(|path| path.path() == api)
        {
            return Err(Error::InvalidRequest(
                "expected a route path without a query".into(),
            ));
        }
        let endpoint = ArcH3Endpoint::from(self.clone());
        let previous = endpoint.0.write().unwrap().router.insert(
            method,
            api,
            Arc::new(move |req, res| Box::pin(handle(req, res))),
        );
        drop(previous);
        Ok(())
    }
}
