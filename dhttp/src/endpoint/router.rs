use std::{collections::HashMap, sync::Arc};

use futures::future::BoxFuture;

use crate::{Error, Method, Read, Request, Response, Result, Write};

macro_rules! server_method {
    ($name:ident, $method:ident) => {
        server_method!(fn $name, $method, route);
    };
    (pub $name:ident, $method:ident) => {
        server_method!(pub fn $name, $method, insert, mut);
    };
    ($vis:vis fn $name:ident, $method:ident, $register:ident $(, $mutable:ident)?) => {
        $vis fn $name<F, Fut>(& $($mutable)? self, api: &str, handle: F) -> Result<()>
        where
            F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = h3x::Result<()>> + Send + 'static,
        {
            self.$register(Method::$method, api, handle)?;
            Ok(())
        }
    };
}
pub(super) use server_method;

type Handler =
    dyn Fn(Request<Read>, Response<Write>) -> BoxFuture<'static, h3x::Result<()>> + Send + Sync;

/// A set of HTTP routes to install with [`AsServer::serve`](crate::AsServer::serve).
#[derive(Default)]
pub struct Router(HashMap<Method, HashMap<String, Arc<Handler>>>);

impl Router {
    /// Register a handler and return the previous handler for this method and path, if any.
    pub fn insert<F, Fut>(
        &mut self,
        method: Method,
        path: &str,
        handle: F,
    ) -> Result<Option<Arc<Handler>>>
    where
        F: Fn(Request<Read>, Response<Write>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = h3x::Result<()>> + Send + 'static,
    {
        if !path
            .parse::<http::uri::PathAndQuery>()
            .is_ok_and(|parsed| parsed.path() == path)
        {
            return Err(Error::InvalidRequest(
                "expected a route path without a query".into(),
            ));
        }
        let handler: Arc<Handler> = Arc::new(move |req, res| Box::pin(handle(req, res)));
        Ok(self
            .0
            .entry(method)
            .or_default()
            .insert(path.to_owned(), handler))
    }

    server_method!(pub get, GET);
    server_method!(pub head, HEAD);
    server_method!(pub put, PUT);
    server_method!(pub post, POST);
    server_method!(pub delete, DELETE);
    server_method!(pub patch, PATCH);
    server_method!(pub options, OPTIONS);
    server_method!(pub trace, TRACE);
    server_method!(pub query, QUERY);

    pub(super) fn lookup(&self, method: &Method, mut path: &str) -> Option<Arc<Handler>> {
        let paths = self.0.get(method)?;
        while !path.is_empty() {
            if let Some(handler) = paths.get(path) {
                return Some(handler.clone());
            }
            // Try /a/b, /a/, /a, then /.
            path = match path.strip_suffix('/') {
                Some(parent) => parent,
                None => &path[..=path.rfind('/')?],
            };
        }
        None
    }
}
