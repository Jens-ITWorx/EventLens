// After pyevtx-rs 0.19.0 (src/py_err.rs, MIT/Apache-2.0, (c) Omer Ben-Amram) so that
// native errors surface as the same Python exception types as the `evtx` wheel's,
// which backend/app/parser.py classifies.
use std::{error::Error, io};

use pyo3::exceptions::{PyFileNotFoundError, PyNotImplementedError, PyOSError, PyRuntimeError};
use pyo3::PyErr;

use evtx::err::{ChunkError, DeserializationError, EvtxError, InputError, SerializationError};

pub(crate) struct PyEvtxError(pub(crate) EvtxError);

fn error_message(error: &(dyn Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

fn io_error(e: &io::Error, message: String) -> PyErr {
    match e.kind() {
        io::ErrorKind::NotFound => PyFileNotFoundError::new_err(message),
        _ => PyOSError::new_err(message),
    }
}

impl From<PyEvtxError> for PyErr {
    fn from(err: PyEvtxError) -> Self {
        let message = error_message(&err.0);
        match err.0 {
            EvtxError::FailedToParseChunk { source, .. } => match *source {
                ChunkError::FailedToSeekToChunk(io) | ChunkError::FailedToReadChunk(io) => io_error(&io, message),
                _ => PyRuntimeError::new_err(message),
            },
            EvtxError::InputError(InputError::FailedToOpenFile { source, .. }) => io_error(&source, message),
            EvtxError::SerializationError(SerializationError::Unimplemented { .. })
            | EvtxError::Unimplemented { .. } => PyNotImplementedError::new_err(message),
            EvtxError::DeserializationError(DeserializationError::Io(io)) | EvtxError::IoError(io) => {
                io_error(&io, message)
            }
            EvtxError::DeserializationError(DeserializationError::FailedToDeserializeTemplate { source, .. }) => {
                match *source {
                    DeserializationError::Io(io) => io_error(&io, message),
                    _ => PyRuntimeError::new_err(message),
                }
            }
            _ => PyRuntimeError::new_err(message),
        }
    }
}
