use std::fmt::Display;

use crate::{exceptions::OoniErr, OoniResult};
use base64::prelude::*;
use pyo3::{prelude::*, types::PyString};

pub fn to_pystring<T: serde::Serialize>(py: Python<'_>, value: &T) -> Py<PyString> {
    // We consider a bad serialization as a programming error since most of the times
    // we want to serialize a structure made by us that should be well-formed
    let bytes =
        postcard::to_allocvec(value).unwrap_or_else(|e| panic!("Could not serialize value: {e}"));

    let encoded = BASE64_STANDARD.encode(bytes);

    PyString::new(py, &encoded).into()
}

pub fn from_pystring<T: serde::de::DeserializeOwned + Send>(
    py: Python<'_>,
    py_string: &Py<PyString>,
) -> OoniResult<T> {
    // We consider bad deserialization an user error, since most of the time
    // what we are deserializing comes from the user in python world
    let s = to_dser_err(py_string.to_str(py))?;
    py.detach(|| {
        let bytes = to_dser_err(BASE64_STANDARD.decode(s))?;
        let (value, rest) = to_dser_err(postcard::take_from_bytes::<T>(bytes.as_ref()))?;
        // Reject trailing bytes so each value has a single valid encoding
        if !rest.is_empty() {
            return Err(OoniErr::DeserializationFailed {
                reason: format!("{} unexpected trailing bytes", rest.len()),
            });
        }
        Ok(value)
    })
}

fn to_dser_err<T, E: Display>(x: Result<T, E>) -> Result<T, OoniErr> {
    x.map_err(|e| OoniErr::DeserializationFailed {
        reason: e.to_string(),
    })
}
