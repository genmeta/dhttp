use std::sync::Arc;

use super::ArcH3Endpoint;
use crate::{Endpoint, Error, Method, Read, Request, Response, Result, Write};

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

/// Register HTTP handlers without opening a QUIC listener. When both traits
/// are in scope, call `ServerAction::get(&ep, path, handle)` or `ClientAction::get(&ep, url)`.
pub trait ServerAction {
    /// Register or replace the handler for an exact method and path.
    fn route<F, Fut>(&self, method: Method, api: &str, handle: F) -> Result<()>
    where
        F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = h3x::Result<()>> + Send + 'static;

    /// Handle requests that do not match any registered method and path.
    fn fallback<F, Fut>(&self, handle: F) -> Result<()>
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

    fn fallback<F, Fut>(&self, handle: F) -> Result<()>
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
            .fallback
            .replace(Arc::new(move |req, res| Box::pin(handle(req, res))));
        drop(previous);
        Ok(())
    }
}
