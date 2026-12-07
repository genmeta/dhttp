use crate::{
    BodyReader, Client, Error, ErrorCode, Result,
    lifecycle::{Operation, Scope},
};
use futures::{FutureExt, future::BoxFuture};
use http_body_util::{BodyExt, StreamBody};
use std::{
    future::Future,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::Mutex;

/// Standard request; verified HandshakeSummary remains in its extensions.
pub type ServerRequest = http::Request<BodyReader>;
pub type ServerResponse = http::Response<dhttp::Body>;

type Handler =
    Arc<dyn Fn(ServerRequest) -> BoxFuture<'static, Result<ServerResponse>> + Send + Sync>;

#[derive(Clone)]
struct Service {
    handler: Handler,
    scope: Scope,
}

impl tower_service::Service<http::Request<dhttp::Body>> for Service {
    type Response = ServerResponse;
    type Error = dhttp::BoxError;
    type Future = BoxFuture<'static, std::result::Result<Self::Response, Self::Error>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(
            self.scope
                .ensure_open()
                .map_err(|error| Box::new(error) as _),
        )
    }
    fn call(&mut self, request: http::Request<dhttp::Body>) -> Self::Future {
        let scope = self.scope.clone();
        let handler = self.handler.clone();
        Box::pin(async move {
            let operation = scope.register()?;
            let reading = scope.register()?;
            let (parts, body) = request.into_parts();
            let (body, worker) = BodyReader::bridge(body, reading.state.clone());
            tokio::spawn(async move {
                let _ = worker.await;
                drop(reading);
            });
            let request = http::Request::from_parts(parts, body);
            // Includes synchronous callback panics and future panics. Neither is
            // exposed to the caller as exception text or allowed to kill the service.
            let handled =
                std::panic::AssertUnwindSafe(async move { handler(request).await }).catch_unwind();
            let response = operation
                .state
                .run(async {
                    Ok(match handled.await {
                        Ok(Ok(response)) => response,
                        failed => {
                            if let Ok(Err(error)) = failed {
                                tracing::warn!(%error, "SDK handler failed");
                            } else {
                                tracing::warn!("SDK handler panicked");
                            }
                            http::Response::builder()
                                .status(500)
                                .body(dhttp::Body::default())
                                .unwrap()
                        }
                    })
                })
                .await?;
            Ok(response.map(|body| owned_body(body, operation)))
        })
    }
}

// Retain handler ownership through response EOF, not just until headers return.
fn owned_body(body: dhttp::Body, operation: Operation) -> dhttp::Body {
    let frames = futures::stream::unfold(Some((body, operation)), |active| async move {
        let (mut body, operation) = active?;
        let frame = tokio::select! {
            biased;
            _ = operation.state.cancel.cancelled() => Err(operation.state.error().into()),
            frame = body.frame() => frame?,
        };
        // Release the operation before the caller observes an error or EOF.
        let active = frame.is_ok().then_some((body, operation));
        Some((frame, active))
    });
    StreamBody::new(frames).boxed_unsync()
}

#[derive(Clone)]
pub struct Listener(Arc<ListenerInner>);
struct ListenerInner {
    state: Arc<crate::lifecycle::OperationState>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Listener {
    /// Stop new admission first, then cancel owned handlers and body tasks.
    /// Idempotent; no implicit drain or promise to close shared connections.
    pub async fn close(&self) {
        self.0
            .state
            .fail(Error::new(ErrorCode::Closed, "listener closed"));
        let mut task = self.0.task.lock().await;
        if let Some(task) = task.take() {
            let _ = task.await;
        }
    }
}
impl Drop for ListenerInner {
    fn drop(&mut self) {
        self.state
            .fail(Error::new(ErrorCode::Closed, "listener dropped"));
    }
}

impl Client {
    /// Register a named endpoint's service. Anonymous handles cannot listen.
    /// Default discovery/publication will be layered here in the next stage.
    pub async fn listen<F, Fut>(&self, scopes: dhttp::Scopes, handler: F) -> Result<Listener>
    where
        F: Fn(ServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ServerResponse>> + Send + 'static,
    {
        let _control = self.inner.control.lock().await;
        let operation = self.inner.scope.register()?;
        let endpoint = self.inner.endpoint.read().await.clone();
        if endpoint.name().is_none() {
            return Err(Error::new(
                ErrorCode::Identity,
                "anonymous client cannot listen",
            ));
        }
        let state = operation.state.clone();
        let scope = Scope::new();
        let listening = state
            .run(async {
                crate::init().await?;
                endpoint
                    .listen(
                        scopes,
                        Service {
                            handler: Arc::new(move |request| Box::pin(handler(request))),
                            scope: scope.clone(),
                        },
                    )
                    .map_err(Into::into)
            })
            .await?;
        let task_state = state.clone();
        let task = tokio::spawn(async move {
            task_state.cancel.cancelled().await;
            drop(listening);
            scope.close().await;
            drop(operation);
        });
        Ok(Listener(Arc::new(ListenerInner {
            state,
            task: Mutex::new(Some(task)),
        })))
    }
}

#[cfg(test)]
#[path = "../tests/unit/server.rs"]
mod tests;
