use std::{collections::HashMap, sync::Arc};

use dquic::dbasis::FutureValue;
use futures::future::BoxFuture;

use crate::{Method, Read, Request, Response, Write};

pub(crate) type Handler =
    dyn Fn(Request<Read>, Response<Write>) -> BoxFuture<'static, h3x::Result<()>> + Send + Sync;

#[derive(Default)]
pub(crate) struct Router {
    routes: HashMap<String, HashMap<Method, Arc<Handler>>>,
    pub(crate) fallback: Option<Arc<Handler>>,
    // All H3 receive loops share this, including anonymous connections outside the pool.
    pub(crate) closed: FutureValue<()>,
}

impl Router {
    // Return the old handlers so they can be dropped outside the endpoint lock.
    pub(crate) fn close(&mut self) -> Self {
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
            .entry(path.to_owned())
            .or_default()
            .insert(method, handler)
    }

    pub(crate) fn get(&self, method: &Method, path: &str) -> Option<Arc<Handler>> {
        self.routes
            .get(path)
            .and_then(|methods| methods.get(method))
            .or(self.fallback.as_ref())
            .cloned()
    }
}
