use crate::{Error, ErrorCode, binding as b};
use ::napi::{
    Error as NError, Result as NResult,
    bindgen_prelude::{Buffer, Either, FnArgs, Function, Promise},
};
use napi_derive::napi;
use std::sync::Arc;

type Result<T> = NResult<T>;
impl From<Error> for NError {
    fn from(error: Error) -> Self {
        NError::from_reason(serde_json::json!({"dhttp":true,"code":error.code.as_str(),"message":error.message,"protocolCode":error.protocol_code}).to_string())
    }
}
fn callback_error(error: NError) -> Error {
    Error::new(ErrorCode::Producer, error.reason)
}

type Fields = b::Fields<Buffer>;

#[napi(object)]
pub struct Authority {
    pub name: String,
    pub certificates: Vec<Buffer>,
    pub public_key: Buffer,
    pub owner_hash: String,
    pub subject_key_identifier: Buffer,
}
impl From<b::Authority> for Authority {
    fn from(a: b::Authority) -> Self {
        Self {
            name: a.name,
            certificates: a.certificates.into_iter().map(Into::into).collect(),
            public_key: a.public_key.into(),
            owner_hash: a.owner_hash,
            subject_key_identifier: a.subject_key_identifier.into(),
        }
    }
}

#[napi]
pub async fn init(peers: Vec<(String, String)>, root_certificates: Option<Buffer>) -> Result<()> {
    b::init(peers, root_certificates.map(|bytes| bytes.to_vec()))
        .await
        .map_err(Into::into)
}
#[napi]
pub fn addresses() -> Vec<String> {
    b::addresses()
}

#[napi]
pub struct NativeClient(crate::Client);
#[napi]
impl NativeClient {
    #[napi(factory)]
    pub fn anonymous() -> Self {
        Self(crate::Client::anonymous())
    }
    #[napi(factory)]
    pub async fn load(name: String) -> Result<Self> {
        Ok(Self(crate::Client::load(name).await?))
    }
    #[napi(factory)]
    pub async fn load_from(path: String) -> Result<Self> {
        Ok(Self(crate::Client::load_from(path).await?))
    }
    #[napi]
    pub async fn name(&self) -> Option<String> {
        self.0.name().await
    }
    #[napi]
    pub async fn sign(&self, data: Buffer) -> Result<Buffer> {
        Ok(b::sign(&self.0, data.to_vec()).await?.into())
    }
    #[napi]
    pub async fn reload(&self) -> Result<()> {
        self.0.reload().await.map_err(Into::into)
    }
    #[napi]
    pub async fn close(&self) {
        self.0.close().await;
    }
    #[napi]
    pub async fn local_authority(&self) -> Result<Option<Authority>> {
        Ok(b::local_authority(&self.0).await?.map(Into::into))
    }
    #[napi]
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        &self,
        method: String,
        url: String,
        headers: Fields,
        has_body: bool,
        timeout_ms: Option<u32>,
        owner_hash: Option<String>,
        trailers: Fields,
    ) -> Result<NativeExchange> {
        b::Exchange::start(
            &self.0, method, url, headers, has_body, timeout_ms, owner_hash, trailers,
        )
        .await
        .map(NativeExchange)
        .map_err(Into::into)
    }
    #[napi]
    pub async fn listen(
        &self,
        scopes: Vec<String>,
        handler: &NativeHandler,
    ) -> Result<NativeListener> {
        let callback = handler.callback.clone();
        let listener = b::listen(&self.0, scopes, move |inner| {
            let callback = callback.clone();
            async move {
                let result = callback
                    .call_async_catch((NativeIncoming(inner),).into())
                    .await
                    .map_err(callback_error)?;
                if let Either::A(promise) = result {
                    promise.await.map_err(callback_error)?;
                }
                Ok(())
            }
        })
        .await?;
        Ok(NativeListener(listener))
    }
}
type Callback = ::napi::threadsafe_function::ThreadsafeFunction<
    FnArgs<(NativeIncoming,)>,
    Either<Promise<()>, ()>,
    FnArgs<(NativeIncoming,)>,
    ::napi::Status,
    false,
    true,
>;
#[napi]
pub struct NativeHandler {
    callback: Arc<Callback>,
}
#[napi]
impl NativeHandler {
    #[napi(constructor)]
    pub fn new(
        handler: Function<'_, FnArgs<(NativeIncoming,)>, Either<Promise<()>, ()>>,
    ) -> Result<Self> {
        let callback = handler
            .build_threadsafe_function::<FnArgs<(NativeIncoming,)>>()
            .callee_handled::<false>()
            .weak::<true>()
            .build()?;
        Ok(Self {
            callback: Arc::new(callback),
        })
    }
}
#[napi]
pub struct NativeExchange(b::Exchange);
#[napi]
impl NativeExchange {
    #[napi]
    pub async fn response(&self) -> Result<NativeResponse> {
        Ok(NativeResponse(self.0.response().await?))
    }
    #[napi(getter)]
    pub fn upload(&self) -> Result<NativeUpload> {
        Ok(NativeUpload(self.0.writer()?))
    }
    #[napi]
    pub fn cancel(&self) {
        self.0.cancellation.cancel();
    }
}
#[napi]
pub struct NativeResponse(http::Response<Arc<crate::BodyReader>>);
#[napi]
impl NativeResponse {
    #[napi(getter)]
    pub fn status(&self) -> u16 {
        self.0.status().as_u16()
    }
    #[napi(getter)]
    pub fn headers(&self) -> Fields {
        b::fields(self.0.headers())
    }
    #[napi]
    pub fn authority(&self) -> Result<Option<Authority>> {
        Ok(b::response_authority(&self.0)?.map(Into::into))
    }
    #[napi(getter)]
    pub fn body(&self) -> NativeBody {
        NativeBody(self.0.body().clone())
    }
}
#[napi]
pub struct NativeIncoming(Arc<b::Incoming>);
#[napi]
impl NativeIncoming {
    #[napi]
    pub fn local_authority(&self) -> Result<Authority> {
        Ok(b::Authority::local(self.0.local_authority()?)?.into())
    }
    #[napi]
    pub async fn sign(&self, data: Buffer) -> Result<Buffer> {
        Ok(b::sign_authority(self.0.local_authority()?, data.as_ref())?.into())
    }
    #[napi(getter)]
    pub fn method(&self) -> String {
        self.0.request.method().to_string()
    }
    #[napi(getter)]
    pub fn url(&self) -> String {
        self.0.request.uri().to_string()
    }
    #[napi(getter)]
    pub fn headers(&self) -> Fields {
        b::fields(self.0.request.headers())
    }
    #[napi]
    pub fn authority(&self) -> Result<Option<Authority>> {
        Ok(self.0.remote_authority()?.map(Into::into))
    }
    #[napi(getter)]
    pub fn body(&self) -> NativeBody {
        NativeBody(self.0.request.body().clone())
    }
    #[napi]
    pub fn respond(&self, status: u16, headers: Fields) -> Result<NativeUpload> {
        Ok(NativeUpload(Arc::new(self.0.respond(status, headers)?)))
    }
}
#[napi]
pub struct NativeBody(Arc<crate::BodyReader>);
#[napi]
impl NativeBody {
    #[napi]
    pub async fn read(&self) -> Result<Option<Buffer>> {
        self.0
            .next()
            .await
            .map(|bytes| bytes.map(|bytes| bytes.to_vec().into()))
            .map_err(Into::into)
    }
    #[napi]
    pub async fn trailers(&self) -> Result<Fields> {
        Ok(b::fields(&self.0.trailers().await?))
    }
    #[napi]
    pub fn cancel(&self) {
        self.0.cancel();
    }
    #[napi]
    pub async fn closed(&self) {
        self.0.closed().await;
    }
}
#[napi]
pub struct NativeUpload(Arc<crate::UploadWriter>);
#[napi]
impl NativeUpload {
    #[napi]
    pub async fn write(&self, bytes: Buffer) -> Result<()> {
        self.0.send(bytes).await.map_err(Into::into)
    }
    #[napi]
    pub async fn finish(&self, trailers: Fields) -> Result<()> {
        self.0
            .finish(b::headers(trailers)?)
            .await
            .map_err(Into::into)
    }
    #[napi]
    pub fn fail(&self, message: String) {
        self.0.fail(Error::new(ErrorCode::Producer, message));
    }
    #[napi]
    pub async fn closed(&self) {
        self.0.closed().await;
    }
}
#[napi]
pub struct NativeListener(crate::Listener);
#[napi]
impl NativeListener {
    #[napi]
    pub async fn close(&self) {
        self.0.close().await;
    }
}

#[napi]
pub fn verify_signature(public_key: Buffer, data: Buffer, signature: Buffer) -> Result<bool> {
    b::verify(public_key.to_vec(), data.to_vec(), signature.to_vec()).map_err(Into::into)
}
