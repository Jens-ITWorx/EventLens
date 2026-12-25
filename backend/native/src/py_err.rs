// Copied from pyevtx-rs 0.12.1 (src/py_err.rs, MIT/Apache-2.0, (c) Omer Ben-Amram) so
// that native errors surface as the same Python exception types as the
// `evtx` wheel's, which backend/app/parser.py classifies.
use std::io;

use pyo3::{
    exceptions::PyFileNotFoundError, exceptions::PyNotImplementedError, exceptions::PyOSError,
    exceptions::PyRuntimeError, PyErr,
};

use evtx::err;
use evtx::err::{ChunkError, DeserializationError, EvtxError, InputError, SerializationError};

pub(crate) struct PyEvtxError(pub(crate) EvtxError);

pub(crate) fn py_err_from_io_err(e: &io::Error) -> PyErr {
    match e.kind() {
        io::ErrorKind::NotFound => PyErr::new::<PyFileNotFoundError, _>(format!("{e}")),
        _ => PyErr::new::<PyOSError, _>(format!("{e}")),
    }
}

impl From<PyEvtxError> for PyErr {
    fn from(err: PyEvtxError) -> Self {
        match err.0 {
            err::EvtxError::FailedToParseChunk {
                chunk_id: _,
                source,
            } => match *source {
                ChunkError::FailedToSeekToChunk(io) => py_err_from_io_err(&io),
                other => PyErr::new::<PyRuntimeError, _>(format!("{other}")),
            },
            EvtxError::InputError(e) => match e {
                InputError::FailedToOpenFile {
                    source: inner,
                    path: _,
                } => py_err_from_io_err(&inner),
            },
            EvtxError::SerializationError(e) => match e {
                SerializationError::Unimplemented { .. } => {
                    PyErr::new::<PyNotImplementedError, _>(format!("{e}"))
                }
                _ => PyErr::new::<PyRuntimeError, _>(format!("{e}")),
            },
            EvtxError::DeserializationError(e) => match e {
                DeserializationError::Io(ref io) => py_err_from_io_err(io),
                DeserializationError::FailedToDeserializeTemplate { ref source, .. } => {
                    match **source {
                        DeserializationError::Io(ref io) => py_err_from_io_err(io),
                        _ => PyErr::new::<PyRuntimeError, _>(format!("{e}")),
                    }
                }
                _ => PyErr::new::<PyRuntimeError, _>(format!("{e}")),
            },
            EvtxError::Unimplemented { .. } => {
                PyErr::new::<PyNotImplementedError, _>(format!("{}", err.0))
            }
            EvtxError::IoError(io) => py_err_from_io_err(&io),
            _ => PyErr::new::<PyRuntimeError, _>(format!("{}", err.0)),
        }
    }
}
