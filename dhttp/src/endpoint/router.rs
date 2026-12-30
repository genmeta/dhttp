use std::{collections::HashMap, sync::Arc};

use futures::future::BoxFuture;

use crate::{Method, Read, Request, Response, Write};

pub(crate) type Handler =
    dyn Fn(Request<Read>, Response<Write>) -> BoxFuture<'static, h3x::Result<()>> + Send + Sync;

#[derive(Default)]
pub(crate) struct Router(HashMap<Method, HashMap<String, Arc<Handler>>>);

impl Router {
    pub(crate) fn insert(
        &mut self,
        method: Method,
        path: &str,
        handler: Arc<Handler>,
    ) -> Option<Arc<Handler>> {
        self.0
            .entry(method)
            .or_default()
            .insert(path.to_owned(), handler)
    }

    pub(crate) fn get(&self, method: &Method, mut path: &str) -> Option<Arc<Handler>> {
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
