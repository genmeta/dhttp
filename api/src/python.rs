use crate::{Error, ErrorCode, binding as b};
use ::pyo3::{exceptions::PyRuntimeError, prelude::*};
use b::Authority;
use pyo3_async_runtimes::tokio::future_into_py;
use std::sync::Arc;

fn err(error: Error) -> PyErr {
    Python::attach(|py| {
        let exception = PyRuntimeError::new_err(error.message);
        let value = exception.value(py);
        let _ = value.setattr("code", error.code.as_str());
        let _ = value.setattr("protocol_code", error.protocol_code);
        exception
    })
}
fn producer(error: PyErr) -> Error {
    Error::new(ErrorCode::Producer, error.to_string())
}

fn task<T: for<'py> IntoPyObject<'py> + Send + 'static>(
    py: Python<'_>,
    future: impl Future<Output = crate::Result<T>> + Send + 'static,
) -> PyResult<Bound<'_, PyAny>> {
    future_into_py(py, async move { future.await.map_err(err) })
}

#[pymethods]
impl Authority {
    fn verify(&self, data: Vec<u8>, signature: Vec<u8>) -> PyResult<bool> {
        b::verify(self.public_key.clone(), data, signature).map_err(err)
    }
}

#[pyfunction]
#[pyo3(signature=(peers,root_certificates=None))]
fn init<'py>(
    py: Python<'py>,
    peers: Vec<(String, String)>,
    root_certificates: Option<Vec<u8>>,
) -> PyResult<Bound<'py, PyAny>> {
    task(py, b::init(peers, root_certificates))
}
#[pyfunction]
fn addresses() -> Vec<String> {
    b::addresses()
}

#[pyclass(frozen)]
pub struct NativeClient(crate::Client);
#[pymethods]
impl NativeClient {
    #[staticmethod]
    fn anonymous() -> Self {
        Self(crate::Client::anonymous())
    }
    #[staticmethod]
    fn load(py: Python<'_>, name: String) -> PyResult<Bound<'_, PyAny>> {
        task(py, async move { crate::Client::load(name).await.map(Self) })
    }
    #[staticmethod]
    fn load_from(py: Python<'_>, path: String) -> PyResult<Bound<'_, PyAny>> {
        task(
            py,
            async move { crate::Client::load_from(path).await.map(Self) },
        )
    }
    fn name<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let client = self.0.clone();
        task(py, async move { Ok(client.name().await) })
    }
    fn close<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let client = self.0.clone();
        task(py, async move {
            client.close().await;
            Ok(())
        })
    }
    fn sign<'py>(&self, py: Python<'py>, data: Vec<u8>) -> PyResult<Bound<'py, PyAny>> {
        let client = self.0.clone();
        task(py, async move { b::sign(&client, data).await })
    }
    fn reload<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let client = self.0.clone();
        task(py, async move { client.reload().await })
    }
    fn local_authority<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let client = self.0.clone();
        task(py, async move { b::local_authority(&client).await })
    }
    #[allow(clippy::too_many_arguments)]
    fn start<'py>(
        &self,
        py: Python<'py>,
        method: String,
        url: String,
        headers: b::Fields,
        has_body: bool,
        timeout_ms: Option<u32>,
        owner_hash: Option<String>,
        trailers: b::Fields,
    ) -> PyResult<Bound<'py, PyAny>> {
        let client = self.0.clone();
        task(py, async move {
            b::Exchange::start(
                &client, method, url, headers, has_body, timeout_ms, owner_hash, trailers,
            )
            .await
            .map(|inner| NativeExchange(Arc::new(inner)))
        })
    }
    fn listen<'py>(
        &self,
        py: Python<'py>,
        scopes: Vec<String>,
        handler: Py<PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let locals = pyo3_async_runtimes::tokio::get_current_locals(py)?;
        let client = self.0.clone();
        let handler = Arc::new(handler);
        task(py, async move {
            let listener = b::listen(&client, scopes, move |incoming| {
                let handler = handler.clone();
                let locals = locals.clone();
                async move {
                    let future = Python::attach(|py| {
                        let request = Py::new(py, NativeIncoming(incoming))?;
                        let result = handler.call1(py, (request,))?;
                        pyo3_async_runtimes::into_future_with_locals(&locals, result.into_bound(py))
                    })
                    .map_err(producer)?;
                    future.await.map_err(producer)?;
                    Ok(())
                }
            })
            .await?;
            Ok(NativeListener(listener))
        })
    }
}
#[pyclass(frozen)]
pub struct NativeExchange(Arc<b::Exchange>);
#[pymethods]
impl NativeExchange {
    fn response<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let exchange = self.0.clone();
        task(
            py,
            async move { exchange.response().await.map(NativeResponse) },
        )
    }
    #[getter]
    fn upload(&self) -> PyResult<NativeUpload> {
        self.0.writer().map(NativeUpload).map_err(err)
    }
    fn cancel(&self) {
        self.0.cancellation.cancel();
    }
}
#[pyclass(frozen)]
pub struct NativeResponse(http::Response<Arc<crate::BodyReader>>);
#[pymethods]
impl NativeResponse {
    #[getter]
    fn status(&self) -> u16 {
        self.0.status().as_u16()
    }
    #[getter]
    fn headers(&self) -> b::Fields {
        b::fields(self.0.headers())
    }
    fn authority(&self) -> PyResult<Option<Authority>> {
        b::response_authority(&self.0).map_err(err)
    }
    #[getter]
    fn body(&self) -> NativeBody {
        NativeBody(self.0.body().clone())
    }
}
#[pyclass(frozen)]
pub struct NativeIncoming(Arc<b::Incoming>);
#[pymethods]
impl NativeIncoming {
    fn local_authority(&self) -> PyResult<Authority> {
        b::Authority::local(self.0.local_authority().map_err(err)?).map_err(err)
    }
    fn sign<'py>(&self, py: Python<'py>, data: Vec<u8>) -> PyResult<Bound<'py, PyAny>> {
        let incoming = self.0.clone();
        task(py, async move {
            b::sign_authority(incoming.local_authority()?, &data)
        })
    }
    #[getter]
    fn method(&self) -> String {
        self.0.request.method().to_string()
    }
    #[getter]
    fn url(&self) -> String {
        self.0.request.uri().to_string()
    }
    #[getter]
    fn headers(&self) -> b::Fields {
        b::fields(self.0.request.headers())
    }
    fn authority(&self) -> PyResult<Option<Authority>> {
        self.0.remote_authority().map_err(err)
    }
    #[getter]
    fn body(&self) -> NativeBody {
        NativeBody(self.0.request.body().clone())
    }
    fn respond(&self, status: u16, headers: b::Fields) -> PyResult<NativeUpload> {
        self.0
            .respond(status, headers)
            .map(|inner| NativeUpload(Arc::new(inner)))
            .map_err(err)
    }
}
#[pyclass(frozen)]
pub struct NativeBody(Arc<crate::BodyReader>);
#[pymethods]
impl NativeBody {
    fn read<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let body = self.0.clone();
        task(
            py,
            async move { Ok(body.next().await?.map(|b| b.to_vec())) },
        )
    }
    fn trailers<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let body = self.0.clone();
        task(py, async move {
            Ok(b::fields::<Vec<u8>>(&body.trailers().await?))
        })
    }
    fn cancel(&self) {
        self.0.cancel();
    }
    fn closed<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let body = self.0.clone();
        task(py, async move {
            body.closed().await;
            Ok(())
        })
    }
}

#[pyclass(frozen)]
pub struct NativeUpload(Arc<crate::UploadWriter>);
#[pymethods]
impl NativeUpload {
    fn write<'py>(&self, py: Python<'py>, data: Vec<u8>) -> PyResult<Bound<'py, PyAny>> {
        let upload = self.0.clone();
        task(py, async move { upload.send(data).await })
    }
    fn finish<'py>(&self, py: Python<'py>, trailers: b::Fields) -> PyResult<Bound<'py, PyAny>> {
        let upload = self.0.clone();
        task(
            py,
            async move { upload.finish(b::headers(trailers)?).await },
        )
    }
    fn fail(&self, message: String) {
        self.0.fail(Error::new(ErrorCode::Producer, message));
    }
    fn closed<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let upload = self.0.clone();
        task(py, async move {
            upload.closed().await;
            Ok(())
        })
    }
}
#[pyclass(frozen)]
pub struct NativeListener(crate::Listener);
#[pymethods]
impl NativeListener {
    fn close<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let listener = self.0.clone();
        task(py, async move {
            listener.close().await;
            Ok(())
        })
    }
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(init, module)?)?;
    module.add_function(wrap_pyfunction!(addresses, module)?)?;
    module.add_function(wrap_pyfunction!(verify_signature, module)?)?;
    module.add_class::<NativeClient>()?;
    module.add_class::<NativeExchange>()?;
    module.add_class::<NativeResponse>()?;
    module.add_class::<NativeIncoming>()?;
    module.add_class::<NativeBody>()?;
    module.add_class::<NativeUpload>()?;
    module.add_class::<NativeListener>()?;
    module.add_class::<Authority>()?;
    Ok(())
}

#[pyfunction]
fn verify_signature(public_key: Vec<u8>, data: Vec<u8>, signature: Vec<u8>) -> PyResult<bool> {
    b::verify(public_key, data, signature).map_err(err)
}
