use crate::{
    BodyReader, Client, Error, ErrorCode, Result,
    lifecycle::{Operation, Scope},
};
use dhttp::{
    ArcH3Endpoint, Method, Read, ReadRequest, Request, Response, ServerAction, Write, WriteResponse,
};
use futures::{FutureExt, future::BoxFuture};
use http_body_util::{BodyExt, StreamBody};
use std::{future::Future, sync::Arc};
use tokio::sync::Mutex;

/// Authenticated callers carry a RemoteAuthority in the request extensions.
pub type ServerRequest = http::Request<BodyReader>;
pub type ServerResponse = http::Response<dhttp::Body>;

type Handler =
    Arc<dyn Fn(ServerRequest) -> BoxFuture<'static, Result<ServerResponse>> + Send + Sync>;

#[derive(Clone)]
struct Service {
    handler: Handler,
    scope: Scope,
}

impl Service {
    fn call(
        &self,
        request: http::Request<dhttp::Body>,
    ) -> BoxFuture<'static, Result<ServerResponse>> {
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
    /// Each built-in HTTP method gets its own `/` route. Unregistered methods return 404.
    pub async fn listen<F, Fut>(&self, scopes: dhttp::Scopes, handler: F) -> Result<Listener>
    where
        F: Fn(ServerRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<ServerResponse>> + Send + 'static,
    {
        let _control = self.inner.control.lock().await;
        let operation = self.inner.scope.register()?;
        let Some(endpoint) = self.inner.endpoint.read().unwrap().clone() else {
            return Err(Error::new(
                ErrorCode::Identity,
                "anonymous client cannot listen",
            ));
        };
        let state = operation.state.clone();
        let scope = Scope::new();
        let registered = state
            .run(async {
                crate::init().await?;
                // SDK handles loaded independently can still share the same endpoint.
                static REGISTRATION: std::sync::Mutex<()> = std::sync::Mutex::new(());
                let _registration = REGISTRATION.lock().unwrap();
                let registered = ArcH3Endpoint::from(endpoint.clone());
                if registered.scopes().is_some() {
                    return Err(Error::new(
                        ErrorCode::AlreadyListening,
                        "endpoint is already listening",
                    ));
                }
                let service = Service {
                    handler: Arc::new(move |request| Box::pin(handler(request))),
                    scope: scope.clone(),
                };
                let handle = move |req: Request<Read>, res: Response<Write>| {
                    let service = service.clone();
                    async move {
                        let method = req.method()?;
                        let request = req.read_request().await?;
                        let response = service.call(request).await.map_err(|e| {
                            dhttp::H3ErrorCode::RequestCancelled.stream(e.to_string())
                        })?;
                        res.write_response(response, method).await
                    }
                };
                for method in [
                    Method::GET,
                    Method::HEAD,
                    Method::PUT,
                    Method::POST,
                    Method::DELETE,
                    Method::PATCH,
                    Method::OPTIONS,
                    Method::TRACE,
                    Method::QUERY,
                    Method::CONNECT,
                ] {
                    endpoint.route(method, "/", handle.clone())?;
                }
                if let Err(error) = registered.listen(scopes) {
                    registered.dismiss();
                    return Err(error.into());
                }
                Ok(registered)
            })
            .await?;
        let task_state = state.clone();
        let task = tokio::spawn(async move {
            task_state.cancel.cancelled().await;
            registered.dismiss();
            scope.close().await;
            drop(operation);
        });
        Ok(Listener(Arc::new(ListenerInner {
            state,
            task: Mutex::new(Some(task)),
        })))
    }
}
