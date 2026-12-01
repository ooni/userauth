use std::fmt::Display;

use crate::{exceptions::OoniErr, OoniResult};
use base64::prelude::*;
use bincode::Options;
use pyo3::{prelude::*, types::PyString};
use serde::de::DeserializeOwned;

pub fn to_pystring<T: serde::Serialize>(py: Python<'_>, value: &T) -> Py<PyString> {
    // We consider a bad serialization as a programming error since most of the times
    // we want to serialize a structure made by us that should be well-formed
    let bytes =
        postcard::to_allocvec(value).unwrap_or_else(|e| panic!("Could not serialize value: {e}"));

    let encoded = BASE64_STANDARD.encode(bytes);

    PyString::new(py, &encoded).into()
}

pub fn from_pystring<T: DeserializeOwned + Send>(
    py: Python<'_>,
    py_string: &Py<PyString>,
) -> OoniResult<T> {
    // We consider bad deserialization an user error, since most of the time
    // what we are deserializing comes from the user in python world
    let s = to_dser_err(py_string.to_str(py))?;
    py.detach(|| {
        let bytes = to_dser_err(BASE64_STANDARD.decode(s))?;
        to_dser_err(decode_postcard(&bytes))
    })
}

/// Like [`from_pystring`], but also accepts the bincode 1 encoding used by
/// ooniauth-py 0.3.x and earlier.
///
/// Only meant for long-lived keys (secret key and public parameters) that were
/// saved before the switch to postcard. Protocol messages must not use this.
pub fn from_pystring_with_legacy<T: DeserializeOwned + Send>(
    py: Python<'_>,
    py_string: &Py<PyString>,
) -> OoniResult<T> {
    let s = to_dser_err(py_string.to_str(py))?;
    py.detach(|| {
        let bytes = to_dser_err(BASE64_STANDARD.decode(s))?;
        decode_postcard(&bytes).or_else(|postcard_err| {
            decode_legacy_bincode(&bytes).map_err(|bincode_err| OoniErr::DeserializationFailed {
                reason: format!(
                    "not valid postcard ({postcard_err}) or legacy bincode ({bincode_err})"
                ),
            })
        })
    })
}

/// Decode postcard, rejecting trailing bytes so each value has a single valid encoding
fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let (value, rest) = postcard::take_from_bytes::<T>(bytes).map_err(|e| e.to_string())?;
    if !rest.is_empty() {
        return Err(format!("{} unexpected trailing bytes", rest.len()));
    }
    Ok(value)
}

/// Decode the format written by `bincode::serialize` (bincode 1 defaults:
/// fixed-width integers, little endian), rejecting trailing bytes
fn decode_legacy_bincode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(bytes.len() as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)
        .map_err(|e| e.to_string())
}

fn to_dser_err<T, E: Display>(x: Result<T, E>) -> Result<T, OoniErr> {
    x.map_err(|e| OoniErr::DeserializationFailed {
        reason: e.to_string(),
    })
}
