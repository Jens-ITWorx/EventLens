//! `eventlens_native`: reads EVTX records with the same `evtx` crate, settings
//! and error mapping as the `evtx` Python wheel, and normalizes each record in
//! Rust when that provably matches `backend/app/normalize.py`.
//!
//! The iterator yields one tuple per record, in the order and with the
//! failure points of `PyEvtxParser(...).records_json()`:
//!
//! * `(event_record_id, timestamp, KIND_NORMALIZED, values)`: `values` are the
//!   `NormalizedEvent` fields (see `normalized_to_py`);
//! * `(event_record_id, timestamp, KIND_RAW, json_text)`: the Python
//!   normalizer must handle this record (deferred);
//! * `(event_record_id, timestamp, KIND_OVERSIZED, None)`: the record JSON
//!   exceeds the byte limit and is skipped without being parsed.

use std::fs::File;
use std::sync::Arc;
use std::vec::IntoIter;

use evtx::err::EvtxError;
use evtx::{EvtxParser, EvtxRecord, IntoIterChunks, ParserSettings, SerializedEvtxRecord};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyDict, PyTuple};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod file_like;
pub mod normalize;
mod py_err;

use file_like::{FileOrFileLike, ReadSeek};
use normalize::{Normalized, MAX_RECORD_ID};
use py_err::PyEvtxError;

const KIND_NORMALIZED: u8 = 0;
const KIND_RAW: u8 = 1;
const KIND_OVERSIZED: u8 = 2;

enum Item {
    Normalized(u64, String, Normalized),
    Raw(u64, String, String),
    Oversized(u64, String),
    Error(EvtxError),
}

/// Same rendering as pyevtx-rs `timestamp_to_py_string`.
fn timestamp_to_py_string(timestamp: &impl std::fmt::Display) -> String {
    let ts = timestamp.to_string();
    if ts.ends_with("UTC") {
        ts
    } else {
        format!("{ts} UTC")
    }
}

/// `parser._safe_record_id`: only ids that fit a signed 64-bit integer.
fn safe_record_id(value: u64) -> Option<u64> {
    (i128::from(value) <= MAX_RECORD_ID).then_some(value)
}

/// A record that cannot be parsed or rendered is an error in its own place, as in the wheel.
fn record_item(record: Result<EvtxRecord<'_>, EvtxError>, max_json_bytes: usize) -> Item {
    let record = match record {
        Ok(record) => record,
        Err(error) => return Item::Error(error),
    };
    let record_id = record.event_record_id;
    match record.into_json() {
        Ok(rendered) => make_item(rendered, max_json_bytes),
        Err(source) => Item::Error(EvtxError::FailedToParseRecord { record_id, source: Box::new(source) }),
    }
}

fn make_item(record: SerializedEvtxRecord<String>, max_json_bytes: usize) -> Item {
    let id = record.event_record_id;
    let timestamp = timestamp_to_py_string(&record.timestamp);
    if record.data.len() > max_json_bytes {
        return Item::Oversized(id, timestamp);
    }
    match normalize::normalize_json(&record.data, safe_record_id(id)) {
        Some(normalized) => Item::Normalized(id, timestamp, normalized),
        None => Item::Raw(id, timestamp, record.data),
    }
}

static DATETIME: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
static UTC: PyOnceLock<Py<PyAny>> = PyOnceLock::new();

/// The `NormalizedEvent` field values, in declaration order minus the two
/// constant timestamp-metadata fields (`event`, valid):
/// `(id, timestamp, provider, event_id, level, channel, computer, category,
///   summary, outcome, fields)`.
fn normalized_to_py<'py>(py: Python<'py>, event: Normalized) -> PyResult<Bound<'py, PyTuple>> {
    let datetime = DATETIME.get_or_try_init(py, || -> PyResult<_> {
        Ok(py.import("datetime")?.getattr("datetime")?.unbind())
    })?;
    let utc = UTC.get_or_try_init(py, || -> PyResult<_> {
        Ok(py.import("datetime")?.getattr("UTC")?.unbind())
    })?;
    let ts = event.timestamp;
    let timestamp = datetime.bind(py).call(
        (ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second, ts.microsecond, utc.bind(py)),
        None,
    )?;
    let fields = PyDict::new(py);
    for (key, value) in event.fields {
        fields.set_item(key, value)?;
    }
    PyTuple::new(
        py,
        [
            event.id.into_pyobject(py)?.into_any(),
            timestamp,
            event.provider.into_pyobject(py)?.into_any(),
            event.event_id.into_pyobject(py)?.into_any(),
            event.level.into_pyobject(py)?.into_any(),
            event.channel.into_pyobject(py)?.into_any(),
            event.computer.into_pyobject(py)?.into_any(),
            event.category.into_pyobject(py)?.into_any(),
            event.summary.into_pyobject(py)?.into_any(),
            event.outcome.into_pyobject(py)?.into_any(),
            fields.into_any(),
        ],
    )
}

fn item_to_py(py: Python<'_>, item: Item) -> PyResult<Py<PyAny>> {
    let tuple = match item {
        Item::Normalized(id, timestamp, event) => {
            (id, timestamp, KIND_NORMALIZED, normalized_to_py(py, event)?).into_pyobject(py)?
        }
        Item::Raw(id, timestamp, data) => (id, timestamp, KIND_RAW, data).into_pyobject(py)?,
        Item::Oversized(id, timestamp) => (id, timestamp, KIND_OVERSIZED, py.None()).into_pyobject(py)?,
        Item::Error(error) => return Err(PyEvtxError(error).into()),
    };
    Ok(tuple.into_any().unbind())
}

/// `NativeRecords(path_or_file_like, max_json_bytes)`: iterate EVTX records
/// with one parser thread, like `PyEvtxParser(source, number_of_threads=1)`.
#[pyclass(module = "eventlens_native")]
pub struct NativeRecords {
    chunks: Option<IntoIterChunks<Box<dyn ReadSeek>>>,
    items: IntoIter<Item>,
    settings: Arc<ParserSettings>,
    max_json_bytes: usize,
}

#[pymethods]
impl NativeRecords {
    #[new]
    fn new(path_or_file_like: Py<PyAny>, max_json_bytes: usize) -> PyResult<Self> {
        let source = match FileOrFileLike::from_pyobject(path_or_file_like)? {
            FileOrFileLike::File(path) => Box::new(File::open(path)?) as Box<dyn ReadSeek>,
            FileOrFileLike::FileLike(file) => Box::new(file) as Box<dyn ReadSeek>,
        };
        // pyevtx-rs: ParserSettings::new().ansi_codec(WINDOWS_1252).num_threads(n);
        // WINDOWS_1252 is already the default codec.
        let settings = ParserSettings::new().num_threads(1);
        let parser = EvtxParser::from_read_seek(source)
            .map_err(PyEvtxError)?
            .with_configuration(settings.clone());
        Ok(NativeRecords {
            chunks: Some(parser.into_chunks()),
            items: Vec::new().into_iter(),
            settings: Arc::new(settings),
            max_json_bytes,
        })
    }

    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(mut slf: PyRefMut<'_, Self>, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        loop {
            if let Some(item) = slf.items.next() {
                return item_to_py(py, item).map(Some);
            }
            let this = &mut *slf;
            let Some(chunks) = this.chunks.as_mut() else {
                return Ok(None);
            };
            let settings = Arc::clone(&this.settings);
            let max_json_bytes = this.max_json_bytes;
            // Parse, render and normalize a whole chunk without holding the GIL
            // (file-like reads re-attach on their own), so the API's event loop
            // keeps running while a large upload is analyzed.
            let next: Result<Option<Vec<Item>>, EvtxError> = py.detach(|| match chunks.next() {
                None => Ok(None),
                Some(Err(error)) => Err(error),
                Some(Ok(mut chunk_data)) => match chunk_data.parse(settings) {
                    Err(error) => Err(EvtxError::FailedToParseChunk { chunk_id: 1, source: Box::new(error) }),
                    Ok(mut chunk) => Ok(Some(
                        chunk
                            .iter()
                            .map(|record| record_item(record, max_json_bytes))
                            .collect(),
                    )),
                },
            });
            match next {
                Ok(None) => return Ok(None),
                Ok(Some(items)) => this.items = items.into_iter(),
                Err(error) => return Err(PyEvtxError(error).into()),
            }
        }
    }
}

/// Normalize one record's JSON text natively; `None` means "defer to Python".
/// Exposed for the parity test suite.
#[pyfunction]
#[pyo3(signature = (data, record_id=None))]
fn normalize_json(py: Python<'_>, data: &str, record_id: Option<u64>) -> PyResult<Option<Py<PyAny>>> {
    match normalize::normalize_json(data, record_id.and_then(safe_record_id)) {
        Some(event) => Ok(Some(normalized_to_py(py, event)?.into_any().unbind())),
        None => Ok(None),
    }
}

#[pymodule]
fn eventlens_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<NativeRecords>()?;
    module.add_function(wrap_pyfunction!(normalize_json, module)?)?;
    module.add("KIND_NORMALIZED", KIND_NORMALIZED)?;
    module.add("KIND_RAW", KIND_RAW)?;
    module.add("KIND_OVERSIZED", KIND_OVERSIZED)?;
    module.add("EVTX_CRATE_VERSION", "0.18.0")?;
    Ok(())
}
