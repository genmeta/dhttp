use std::{collections::HashMap, sync::Arc};

use dquic::dbasis::FutureValue;
use futures::future::BoxFuture;

use crate::{Method, Read, Request, Response, Write};

pub(crate) type Handler =
    dyn Fn(Request<Read>, Response<Write>) -> BoxFuture<'static, h3x::Result<()>> + Send + Sync;

#[derive(Default)]
pub(crate) struct Router {
    routes: HashMap<Method, HashMap<String, Arc<Handler>>>,
    // All H3 receive loops share this, including anonymous connections outside the pool.
    pub(crate) closed: FutureValue<()>,
}

impl Router {
    // Return the old handlers so they can be dropped outside the endpoint lock.
    pub(crate) fn clean(&mut self) -> Self {
        self.closed.with_value(());
        let empty = Self {
            closed: self.closed.clone(),
            ..Self::default()
        };
        std::mem::replace(self, empty)
    }

    pub(crate) fn insert(
        &mut self,
        method: Method,
        path: &str,
        handler: Arc<Handler>,
    ) -> Option<Arc<Handler>> {
        self.routes
            .entry(method)
            .or_default()
            .insert(path.to_owned(), handler)
    }

    pub(crate) fn get(&self, method: &Method, mut path: &str) -> Option<Arc<Handler>> {
        let paths = self.routes.get(method)?;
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
