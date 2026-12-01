use base64::prelude::*;
use ooniauth_core::registration::open_registration;
use ooniauth_core::submit::submit;
use ooniauth_core::submit::submit_measurement_hash as core_submit_measurement_hash;
use ooniauth_core::update::*;
use ooniauth_core::{self as ooni, PublicParameters, SecretKey};

use pyo3::{prelude::*, types::PyString};
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pyfunction, gen_stub_pymethods};

use crate::utils::{from_pystring, from_pystring_with_legacy, to_pystring};
use crate::{exceptions::OoniResult, OoniErr};

fn py_string_arg<'py>(
    py: Python<'py>,
    value: &'py Py<PyString>,
    name: &str,
) -> OoniResult<&'py str> {
    value
        .to_str(py)
        .map_err(|e| OoniErr::DeserializationFailed {
            reason: format!("invalid {name}: {e}"),
        })
}

fn base64_32_arg<'py>(
    py: Python<'py>,
    value: &'py Py<PyString>,
    name: &str,
) -> OoniResult<[u8; 32]> {
    BASE64_STANDARD
        .decode(py_string_arg(py, value, name)?)
        .map_err(|e| OoniErr::DeserializationFailed {
            reason: e.to_string(),
        })?
        .try_into()
        .map_err(|value: Vec<u8>| OoniErr::DeserializationFailed {
            reason: format!("{name} must decode to 32 bytes, got {}", value.len()),
        })
}

/// Returns the version of the `ooniauth-core`, the actual protocol implementation.
#[gen_stub_pyfunction(module = "ooniauth-py")]
#[pyfunction]
pub fn get_protocol_version() -> &'static str {
    ooniauth_core::VERSION
}

/// Hash measurement body for submit proof binding.
///
/// Returns a base64-encoded 32-byte hash suitable for use with
/// `UserState.make_submit_request` and `ServerState.handle_submit_request`.
#[gen_stub_pyfunction(module = "ooniauth-py")]
#[pyfunction]
pub fn submit_measurement_hash(measurement: &str) -> String {
    BASE64_STANDARD.encode(core_submit_measurement_hash(measurement.as_bytes()))
}

#[gen_stub_pyclass]
#[pyclass(frozen)]
pub struct ServerState {
    pub state: ooni::ServerState,
}

#[gen_stub_pymethods]
#[pymethods]

impl ServerState {
    #[new]
    pub fn new() -> Self {
        let mut rng = rand::rng();
        Self {
            state: ooni::ServerState::new(&mut rng),
        }
    }

    /// Create a new server state from base64-encoded keys
    /// This is meant to be used by the server, so it can store the keys somewhere and recreate the
    /// state when needed.
    /// Keys saved by ooniauth-py 0.3.x (bincode) are also accepted; `get_secret_key` and
    /// `get_public_parameters` always return the current format.
    #[staticmethod]
    fn from_creds(
        py: Python<'_>,
        public_parameters: Py<PyString>,
        secret_key: Py<PyString>,
    ) -> OoniResult<Self> {
        let pp = from_pystring_with_legacy(py, &public_parameters)?;
        let sk = from_pystring_with_legacy(py, &secret_key)?;

        Ok(Self {
            state: ooni::ServerState::from_creds(sk, pp),
        })
    }

    pub fn get_secret_key(&self, py: Python<'_>) -> Py<PyString> {
        to_pystring(py, self.state.secret_key_ref())
    }

    pub fn get_public_parameters(&self, py: Python<'_>) -> Py<PyString> {
        to_pystring(py, self.state.public_parameters_ref())
    }

    pub fn handle_registration_request(
        &self,
        py: Python<'_>,
        registration_request: Py<PyString>,
    ) -> OoniResult<Py<PyString>> {
        let req = from_pystring(py, &registration_request)?;
        let reply = py.detach(|| self.state.open_registration(req))?;
        let result = to_pystring(py, &reply);
        Ok(result)
    }

    #[staticmethod]
    pub fn today() -> u32 {
        ooni::ServerState::today()
    }

    /// Handle a submit request from the client.
    ///
    /// Both arguments `probe_cc` and `probe_asn` MUST have the following format:
    ///
    /// - probe_cc = two uppercase ASCII letters
    /// - probe_asn = starts with "AS", 3 <= len(probe_asn) <= 12, and the int
    ///               part after AS does not have leading 0s
    ///
    /// This validation is done in backend server validating measurements.
    ///
    /// # Panics
    ///
    /// The arguments `probe_cc` and `probe_asn` will cause a panic (in debug mode) if not valid.
    #[allow(clippy::too_many_arguments)]
    fn handle_submit_request(
        &self,
        py: Python<'_>,
        nym: Py<PyString>,
        request: Py<PyString>,
        probe_cc: Py<PyString>,
        probe_asn: Py<PyString>,
        measurement_hash: Py<PyString>,
        age_range: (u32, u32),
        min_measurement_count: u32,
    ) -> OoniResult<Py<PyString>> {
        // Convert arguments from py types to rust types
        let measurement_hash = base64_32_arg(py, &measurement_hash, "measurement_hash")?;

        self.handle_submit_request_impl(
            py,
            nym,
            request,
            probe_cc,
            probe_asn,
            &measurement_hash,
            age_range,
            min_measurement_count,
        )
    }

    /// Performs a submission request computing the hash from the input
    /// measurement. Computes the hash internally using the
    /// [submit_measurement_hash] function.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_submit_request_with_hash(
        &self,
        py: Python<'_>,
        nym: Py<PyString>,
        request: Py<PyString>,
        probe_cc: Py<PyString>,
        probe_asn: Py<PyString>,
        measurement: Py<PyString>,
        age_range: (u32, u32),
        min_measurement_count: u32,
    ) -> OoniResult<Py<PyString>> {
        let measurement_str = py_string_arg(py, &measurement, "measurement")?;
        let measurement_hash =
            py.detach(|| core_submit_measurement_hash(measurement_str.as_bytes()));

        self.handle_submit_request_impl(
            py,
            nym,
            request,
            probe_cc,
            probe_asn,
            &measurement_hash,
            age_range,
            min_measurement_count,
        )
    }

    fn handle_update_request(
        &self,
        py: Python<'_>,
        req: Py<PyString>,
        old_public_params: Py<PyString>,
        old_secret_key: Py<PyString>,
    ) -> OoniResult<Py<PyString>> {
        let req = from_pystring::<update::Request>(py, &req)?;
        let old_sk = from_pystring_with_legacy::<SecretKey>(py, &old_secret_key)?;
        let old_pp = from_pystring_with_legacy::<PublicParameters>(py, &old_public_params)?;

        let resp = py.detach(|| {
            let mut rng = rand::rng();
            self.state.handle_update(&mut rng, req, &old_sk, &old_pp)
        })?;

        Ok(to_pystring(py, &resp))
    }
}

// Methods in this implementation block are not exposed to Python
impl ServerState {
    #[allow(clippy::too_many_arguments)]
    fn handle_submit_request_impl(
        &self,
        py: Python<'_>,
        nym: Py<PyString>,
        request: Py<PyString>,
        probe_cc: Py<PyString>,
        probe_asn: Py<PyString>,
        measurement_hash: &[u8; 32],
        age_range: (u32, u32),
        min_measurement_count: u32,
    ) -> OoniResult<Py<PyString>> {
        let nym = base64_32_arg(py, &nym, "nym")?;

        let request = from_pystring::<ooniauth_core::submit::SubmitRequest>(py, &request)?;
        let probe_cc = py_string_arg(py, &probe_cc, "probe_cc")?;
        let probe_asn = py_string_arg(py, &probe_asn, "probe_asn")?;

        let result = py.detach(|| {
            let mut rng = rand::rng();
            self.state.handle_submit(
                &mut rng,
                request,
                &nym,
                probe_cc,
                probe_asn,
                measurement_hash,
                age_range.0..age_range.1,
                min_measurement_count..u32::MAX,
            )
        })?;

        Ok(to_pystring(py, &result))
    }
}

impl Default for ServerState {
    fn default() -> Self {
        Self::new()
    }
}

#[gen_stub_pyclass]
#[pyclass]
pub struct UserState {
    pub state: ooni::UserState,
    pub registration_client_state: Option<open_registration::ClientState>,
    pub submit_client_state: Option<submit::ClientState>,
    pub update_client_state: Option<update::ClientState>,
}

#[gen_stub_pymethods]
#[pymethods]
impl UserState {
    #[new]
    pub fn new(py: Python<'_>, public_params: Py<PyString>) -> OoniResult<Self> {
        let params = from_pystring_with_legacy(py, &public_params)?;
        Ok(Self {
            state: ooni::UserState::new(params),
            registration_client_state: None,
            submit_client_state: None,
            update_client_state: None,
        })
    }

    pub fn get_credential(&self, py: Python<'_>) -> Option<Py<PyString>> {
        self.state.get_credential().map(|c| to_pystring(py, c))
    }

    /// Restore a base64-encoded client credential saved with CMZ 0.2 / bincode 1.
    /// The credential must match this user's public parameters. On failure,
    /// the current credential is unchanged. Its MAC is checked on submission.
    pub fn load_legacy_credential(
        &mut self,
        py: Python<'_>,
        credential: Py<PyString>,
    ) -> OoniResult<()> {
        let bytes = BASE64_STANDARD
            .decode(py_string_arg(py, &credential, "credential")?)
            .map_err(|e| OoniErr::DeserializationFailed {
                reason: e.to_string(),
            })?;
        py.detach(|| self.state.load_legacy_credential(&bytes))?;
        Ok(())
    }

    pub fn set_public_params(
        &mut self,
        py: Python<'_>,
        new_public_params: Py<PyString>,
    ) -> OoniResult<()> {
        let params = from_pystring_with_legacy(py, &new_public_params)?;
        self.state.pp = params;
        Ok(())
    }

    pub fn make_registration_request(&mut self, py: Python<'_>) -> OoniResult<Py<PyString>> {
        let req = py.detach(|| -> OoniResult<_> {
            let mut rng = rand::rng();
            let (req, state) = self.state.request(&mut rng)?;
            self.registration_client_state = Some(state);
            Ok(req)
        })?;
        Ok(to_pystring(py, &req))
    }

    /// Handle a registration response sent by the server, updating your credentials
    ///
    /// Note that this function will only work if you previously called
    /// `make_registration_request`
    pub fn handle_registration_response(
        &mut self,
        py: Python<'_>,
        resp: Py<PyString>,
    ) -> OoniResult<()> {
        let response = from_pystring::<open_registration::Reply>(py, &resp)?;

        let client_state = self.registration_client_state.take().expect(
            "Calling `handle_registration_response` without a registration client state. \
                    Did you forget to call `make_registration_request` before?",
        );

        py.detach(|| self.state.handle_response(client_state, response))?;

        Ok(())
    }

    /// Make a submission request, to send a measurement to the server
    ///
    /// The arguments `probe_cc` and `probe_asn` MUST have the following format:
    ///
    /// - probe_cc = two uppercase ASCII letters
    /// - probe_asn = starts with "AS", 3 <= len(probe_asn) <= 12, and the int
    ///               part after AS does not have leading 0s
    ///
    /// This validation is done in backend server validating measurements.
    ///
    /// # Panics
    ///
    /// The arguments `probe_cc` and `probe_asn` will cause a panic (in debug mode) if not valid.
    pub fn make_submit_request(
        &mut self,
        py: Python<'_>,
        probe_cc: Py<PyString>,
        probe_asn: Py<PyString>,
        measurement_hash: Py<PyString>,
        age_range: (u32, u32),
        min_measurement_count: u32,
    ) -> OoniResult<SubmitRequest> {
        let measurement_hash = base64_32_arg(py, &measurement_hash, "measurement_hash")?;

        self.make_submit_request_impl(
            py,
            probe_cc,
            probe_asn,
            &measurement_hash,
            age_range,
            min_measurement_count,
        )
    }

    /// Creates a submit request computing the hash from the input measurement.
    /// Computes the hash internally using the [submit_measurement_hash] function
    pub fn make_submit_request_with_hash(
        &mut self,
        py: Python<'_>,
        probe_cc: Py<PyString>,
        probe_asn: Py<PyString>,
        measurement: Py<PyString>,
        age_range: (u32, u32),
        min_measurement_count: u32,
    ) -> OoniResult<SubmitRequest> {
        let measurement_str = py_string_arg(py, &measurement, "measurement")?;
        let measurement_hash =
            py.detach(|| core_submit_measurement_hash(measurement_str.as_bytes()));

        self.make_submit_request_impl(
            py,
            probe_cc,
            probe_asn,
            &measurement_hash,
            age_range,
            min_measurement_count,
        )
    }

    /// Handle a submit response sent by the server, updating your credentials
    ///
    /// Note that this function will only work if you previously called
    /// `make_submit_request`
    pub fn handle_submit_response(
        &mut self,
        py: Python<'_>,
        response: Py<PyString>,
    ) -> OoniResult<()> {
        let response = from_pystring::<submit::Reply>(py, &response)?;

        let submit_state = self.submit_client_state.take().expect(
            "Calling `handle_submit_response` without a submit client state. \
                    Did you forget to call `make_submit_request` before?",
        );

        py.detach(|| self.state.handle_submit_response(submit_state, response))?;

        Ok(())
    }

    /// Creates a credential update request to be sent to the server.
    pub fn make_credential_update_request(&mut self, py: Python<'_>) -> OoniResult<Py<PyString>> {
        let (request, new_state) = py.detach(|| {
            let mut rng = rand::rng();
            self.state.update_request(&mut rng)
        })?;

        self.update_client_state = Some(new_state);

        Ok(to_pystring(py, &request))
    }

    /// Handles the credential update response sent by the server, updating your credentials.
    ///
    /// This function only works if you previosly called `make_credential_update_request`
    pub fn handle_credential_update_response(
        &mut self,
        py: Python<'_>,
        resp: Py<PyString>,
    ) -> OoniResult<()> {
        let response = from_pystring::<update::Reply>(py, &resp)?;

        let update_state = self.update_client_state.take().expect(
            "Calling `handle_submit_response` without a submit client state. \
                    Did you forget to call `make_submit_request` before?",
        );

        py.detach(|| self.state.handle_update_response(update_state, response))?;

        Ok(())
    }
}

// Methods in this implementation block are not exposed to Python
impl UserState {
    fn make_submit_request_impl(
        &mut self,
        py: Python<'_>,
        probe_cc: Py<PyString>,
        probe_asn: Py<PyString>,
        measurement_hash: &[u8; 32],
        age_range: (u32, u32),
        min_measurement_count: u32,
    ) -> OoniResult<SubmitRequest> {
        let probe_cc = py_string_arg(py, &probe_cc, "probe_cc")?;
        let probe_asn = py_string_arg(py, &probe_asn, "probe_asn")?;

        let ((result, client_state), nym) = py.detach(|| {
            let mut rng = rand::rng();
            self.state.submit_request(
                &mut rng,
                probe_cc.into(),
                probe_asn.into(),
                measurement_hash,
                age_range.0..age_range.1,
                min_measurement_count..u32::MAX,
            )
        })?;

        self.submit_client_state = Some(client_state);

        Ok(SubmitRequest {
            nym: to_pystring(py, &nym),
            request: to_pystring(py, &result),
        })
    }
}

#[gen_stub_pyclass]
#[pyclass]
pub struct SubmitRequest {
    #[pyo3(get)]
    pub nym: Py<PyString>,
    #[pyo3(get)]
    pub request: Py<PyString>,
}

#[cfg(test)]
mod tests {
    use crate::OoniErr;
    use base64::{prelude::BASE64_STANDARD, Engine};
    use ooniauth_core::{registration::open_registration::Request, ServerState, UserState};
    use pyo3::{types::PyString, Py, Python};
    use rand::{rng as thread_rng, rngs::ThreadRng};

    fn test_measurement_hash(py: Python<'_>, value: u8) -> Py<PyString> {
        PyString::new(py, &BASE64_STANDARD.encode([value; 32])).into()
    }

    #[test]
    fn test_submit_measurement_hash_wrapper() {
        let measurement = b"measurement:US:AS1234";
        let expected =
            BASE64_STANDARD.encode(ooniauth_core::submit::submit_measurement_hash(measurement));
        assert_eq!(
            crate::submit_measurement_hash(std::str::from_utf8(measurement).unwrap()),
            expected
        );
    }

    #[test]
    fn test_decoding_rejects_trailing_bytes() {
        let (mut rng, client, _server) = setup();
        let (req, _state) = client.request(&mut rng).unwrap();
        let req_bin = postcard::to_allocvec(&req).unwrap();
        pyo3::Python::initialize();
        Python::attach(|py| {
            let valid: Py<PyString> = PyString::new(py, &BASE64_STANDARD.encode(&req_bin)).into();
            assert!(crate::utils::from_pystring::<Request>(py, &valid).is_ok());

            let mut padded = req_bin.clone();
            padded.push(0);
            let padded: Py<PyString> = PyString::new(py, &BASE64_STANDARD.encode(padded)).into();
            assert!(matches!(
                crate::utils::from_pystring::<Request>(py, &padded),
                Err(OoniErr::DeserializationFailed { .. })
            ));
        });
    }

    // Test-only keys saved by ooniauth-py 0.3.3 (bincode 1), taken from the
    // ooniprobe backend health check
    const LEGACY_SECRET_KEY: &str = "AUGQSPO28+QLlf8fKhQjqAD2Ehjn0Q471Yavs7n0qsYJ0nnZ1G/Y2LqvjC3Stq0o9Ka6lB2Xq9EDIEOFhQsjbQQDAAAAAAAAAGk422WHZ5MEPCTMbaj4sDvW27Yvl+pRzDuuTasyEpIDRCEzgL3tIOErnbYtca/68gHUxIfXRCDtcSMEvxVhSAynRFLeT0pXf5fRFwX4gbzNVgvzh0MthADyh7UUPmj6BQ==";
    const LEGACY_PUBLIC_PARAMS: &str = "AaJpxHsB+x4axWCrFxohF+ML5inYWbPbVQro9YGxb9NVAcgzlHrnd7PLfwWQe69W3ZLcGe4R/CnbFBwhCfdfvvpCAwAAAAAAAAAkAklNBr7fMUrdkeNT360ZsLTGN8A7kKMX6b60tJ5YCBLJ9QJdwnkp12VHPgND2/chraDFw8snqfq0JDZI2tJ04sqKzWi+y57qzh0HG+pkZ3xe7RceyE4isTs7ZRzriwA=";

    fn pystr(py: Python<'_>, s: &str) -> Py<PyString> {
        PyString::new(py, s).into()
    }

    #[test]
    fn test_legacy_keys_load_and_work() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let server = crate::ServerState::from_creds(
                py,
                pystr(py, LEGACY_PUBLIC_PARAMS),
                pystr(py, LEGACY_SECRET_KEY),
            )
            .unwrap();

            // Keys are re-exported in the new format
            let pp = server.get_public_parameters(py);
            let sk = server.get_secret_key(py);
            assert_ne!(pp.to_str(py).unwrap(), LEGACY_PUBLIC_PARAMS);
            assert_ne!(sk.to_str(py).unwrap(), LEGACY_SECRET_KEY);
            let reloaded = crate::ServerState::from_creds(py, pp, sk).unwrap();

            // A client given the old-format params can register with both servers
            for server in [&server, &reloaded] {
                let mut client =
                    crate::UserState::new(py, pystr(py, LEGACY_PUBLIC_PARAMS)).unwrap();
                let req = client.make_registration_request(py).unwrap();
                let resp = server.handle_registration_request(py, req).unwrap();
                client.handle_registration_response(py, resp).unwrap();
            }
        });
    }

    #[test]
    fn test_legacy_keys_round_trip() {
        // Keys encoded the way ooniauth-py 0.3.x did decode to the same values
        let (_, _, server) = setup();
        let sk = BASE64_STANDARD.encode(bincode::serialize(server.secret_key_ref()).unwrap());
        let pp = BASE64_STANDARD.encode(bincode::serialize(server.public_parameters_ref()).unwrap());
        pyo3::Python::initialize();
        Python::attach(|py| {
            let loaded = crate::ServerState::from_creds(py, pystr(py, &pp), pystr(py, &sk)).unwrap();
            assert_eq!(
                postcard::to_allocvec(loaded.state.secret_key_ref()).unwrap(),
                postcard::to_allocvec(server.secret_key_ref()).unwrap()
            );
            assert_eq!(
                postcard::to_allocvec(loaded.state.public_parameters_ref()).unwrap(),
                postcard::to_allocvec(server.public_parameters_ref()).unwrap()
            );
        });
    }

    #[test]
    fn test_legacy_fallback_is_keys_only() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            // Protocol messages in the old format are still rejected
            let (mut rng, client, _) = setup();
            let (req, _) = client.request(&mut rng).unwrap();
            let old_req = BASE64_STANDARD.encode(bincode::serialize(&req).unwrap());
            assert!(matches!(
                crate::utils::from_pystring::<Request>(py, &pystr(py, &old_req)),
                Err(OoniErr::DeserializationFailed { .. })
            ));

            // Keys that are neither format fail, and report both errors
            let mut padded = BASE64_STANDARD.decode(LEGACY_SECRET_KEY).unwrap();
            padded.push(0);
            let err = crate::ServerState::from_creds(
                py,
                pystr(py, LEGACY_PUBLIC_PARAMS),
                pystr(py, &BASE64_STANDARD.encode(padded)),
            )
            .err()
            .unwrap();
            let OoniErr::DeserializationFailed { reason } = err else {
                panic!("unexpected error: {err:?}")
            };
            assert!(reason.contains("postcard") && reason.contains("bincode"), "{reason}");
        });
    }

    #[test]
    fn test_encoding_verifies() {
        // Check that the string encoding still let us verify
        let (mut rng, client, server) = setup();
        let (req, _state) = client.request(&mut rng).unwrap();
        let req_bin = postcard::to_allocvec(&req).unwrap();
        let req_str = BASE64_STANDARD.encode(req_bin);
        let req_bin = BASE64_STANDARD.decode(req_str).unwrap();
        let req = postcard::from_bytes::<Request>(&req_bin).unwrap();
        assert!(server.open_registration(req).is_ok());
    }

    #[test]
    fn test_basic_usage() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            // Test "serializing" the server to python
            let server = crate::ServerState::new();

            let (pub_key, secret_key) =
                (server.get_public_parameters(py), server.get_secret_key(py));

            let server = crate::ServerState::from_creds(py, pub_key, secret_key).unwrap();

            // Test registration
            let mut client = crate::UserState::new(py, server.get_public_parameters(py)).unwrap();
            let req = client.make_registration_request(py).unwrap();
            let reg_response = server.handle_registration_request(py, req).unwrap();
            assert!(client
                .handle_registration_response(py, reg_response)
                .is_ok());

            // Test submit
            let cc = PyString::new(py, "VE");
            let asn = PyString::new(py, "AS1234");
            let today = ServerState::today();
            let age_tuple = (today - 30, today + 1);
            let min_msm = 0u32;
            let measurement_hash = test_measurement_hash(py, 1);
            let submit_req = client
                .make_submit_request(
                    py,
                    cc.clone().into(),
                    asn.clone().into(),
                    measurement_hash.clone_ref(py),
                    age_tuple,
                    min_msm,
                )
                .unwrap();

            assert!(server
                .handle_submit_request(
                    py,
                    submit_req.nym,
                    submit_req.request,
                    cc.into(),
                    asn.into(),
                    measurement_hash,
                    age_tuple,
                    min_msm,
                )
                .is_ok());
        });
    }

    #[test]
    fn test_submit_with_hash() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let server = crate::ServerState::new();
            let mut client = crate::UserState::new(py, server.get_public_parameters(py)).unwrap();

            let req = client.make_registration_request(py).unwrap();
            let reg_response = server.handle_registration_request(py, req).unwrap();
            client
                .handle_registration_response(py, reg_response)
                .unwrap();

            let cc: Py<PyString> = PyString::new(py, "VE").into();
            let asn: Py<PyString> = PyString::new(py, "AS1234").into();
            let measurement: Py<PyString> = PyString::new(py, "measurement:VE:AS1234").into();
            let today = ServerState::today();
            let age_tuple = (today - 30, today + 1);
            let min_msm = 0u32;

            let submit_req = client
                .make_submit_request_with_hash(
                    py,
                    cc.clone_ref(py),
                    asn.clone_ref(py),
                    measurement.clone_ref(py),
                    age_tuple,
                    min_msm,
                )
                .unwrap();

            let resp = server
                .handle_submit_request_with_hash(
                    py,
                    submit_req.nym,
                    submit_req.request,
                    cc,
                    asn,
                    measurement,
                    age_tuple,
                    min_msm,
                )
                .unwrap();

            assert!(client.handle_submit_response(py, resp).is_ok());
        });
    }

    #[test]
    fn test_credential_update_simple() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let old_state = crate::ServerState::new();
            let old_pub_params = old_state.get_public_parameters(py);
            let old_secret_key = old_state.get_secret_key(py);

            let mut client = crate::UserState::new(py, old_pub_params.clone_ref(py))
                .expect("Unable to create client");

            // Create new user state
            let new_state = crate::ServerState::new();

            // Register
            let register_req = client
                .make_registration_request(py)
                .expect("Unable to make registration request");
            let resp = old_state
                .handle_registration_request(py, register_req)
                .expect("Unable to handle registration request");
            client
                .handle_registration_response(py, resp)
                .expect("Unable to handle registration response");

            // Update credential
            client
                .set_public_params(py, new_state.get_public_parameters(py))
                .expect("Unable to change public params");
            let update_req = client
                .make_credential_update_request(py)
                .expect("Unable to make credential update request");

            let resp = new_state
                .handle_update_request(py, update_req, old_pub_params, old_secret_key)
                .expect("Bad credential update request");

            client
                .handle_credential_update_response(py, resp)
                .expect("Bad credential update response");
        });
    }

    #[test]
    fn test_credential_update_with_submit() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let old_state = crate::ServerState::new();
            let old_pub_params = old_state.get_public_parameters(py);
            let old_secret_key = old_state.get_secret_key(py);

            let mut client = crate::UserState::new(py, old_pub_params.clone_ref(py))
                .expect("Unable to create client");

            // Register
            let register_req = client
                .make_registration_request(py)
                .expect("Unable to make registration request");
            let resp = old_state
                .handle_registration_request(py, register_req)
                .expect("Unable to handle registration request");
            client
                .handle_registration_response(py, resp)
                .expect("Unable to handle registration response");

            // submit measurement
            let probe_cc: Py<PyString> = PyString::new(py, "VE").into();
            let probe_asn: Py<PyString> = PyString::new(py, "AS8048").into();
            let today = ServerState::today();
            let age_tuple = (today - 30, today + 1);
            let min_msm = 0u32;
            let measurement_hash = test_measurement_hash(py, 1);

            let submit = client
                .make_submit_request(
                    py,
                    probe_cc.clone_ref(py),
                    probe_asn.clone_ref(py),
                    measurement_hash.clone_ref(py),
                    age_tuple,
                    min_msm,
                )
                .expect("Unable to make submit request");

            let resp = old_state
                .handle_submit_request(
                    py,
                    submit.nym,
                    submit.request,
                    probe_cc.clone_ref(py),
                    probe_asn.clone_ref(py),
                    measurement_hash,
                    age_tuple,
                    min_msm,
                )
                .expect("Invalid submit request");

            client
                .handle_submit_response(py, resp)
                .expect("Bad submit response");

            // Create new server state and update credentials
            let new_state = crate::ServerState::new();
            client
                .set_public_params(py, new_state.get_public_parameters(py))
                .expect("Unable to change public params");

            let update_req = client
                .make_credential_update_request(py)
                .expect("Unable to make credential update request");

            let resp = new_state
                .handle_update_request(py, update_req, old_pub_params, old_secret_key)
                .expect("Bad credential update request");

            client
                .handle_credential_update_response(py, resp)
                .expect("Bad credential update response");

            // Now make sure you can send another measurement
            let measurement_hash = test_measurement_hash(py, 2);
            let submit = client
                .make_submit_request(
                    py,
                    probe_cc.clone_ref(py),
                    probe_asn.clone_ref(py),
                    measurement_hash.clone_ref(py),
                    age_tuple,
                    min_msm,
                )
                .expect("Unable to make submit request");

            let resp = new_state
                .handle_submit_request(
                    py,
                    submit.nym,
                    submit.request,
                    probe_cc,
                    probe_asn,
                    measurement_hash,
                    age_tuple,
                    min_msm,
                )
                .expect("Invalid submit request");

            client
                .handle_submit_response(py, resp)
                .expect("Bad submit response");
        });
    }

    type SubmitFixture = (
        crate::ServerState,
        crate::SubmitRequest,
        Py<PyString>,
        Py<PyString>,
        Py<PyString>,
        (u32, u32),
        u32,
    );

    fn submit_fixture(py: Python<'_>) -> SubmitFixture {
        let server = crate::ServerState::new();
        let mut client = crate::UserState::new(py, server.get_public_parameters(py)).unwrap();
        let req = client.make_registration_request(py).unwrap();
        let resp = server.handle_registration_request(py, req).unwrap();
        client.handle_registration_response(py, resp).unwrap();
        let cc: Py<PyString> = PyString::new(py, "VE").into();
        let asn: Py<PyString> = PyString::new(py, "AS1234").into();
        let today = crate::ServerState::today();
        let age_tuple = (today - 30, today + 1);
        let min_msm = 0u32;
        let measurement_hash = test_measurement_hash(py, 1);
        let submit = client
            .make_submit_request(
                py,
                cc.clone_ref(py),
                asn.clone_ref(py),
                measurement_hash.clone_ref(py),
                age_tuple,
                min_msm,
            )
            .unwrap();
        (
            server,
            submit,
            cc,
            asn,
            measurement_hash,
            age_tuple,
            min_msm,
        )
    }

    #[test]
    fn test_handle_submit_request_rejects_short_nym() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let (server, submit, cc, asn, measurement_hash, age_range, min_msm) =
                submit_fixture(py);
            let bad_nym = PyString::new(py, &BASE64_STANDARD.encode([7u8; 31])).into();
            let err = server
                .handle_submit_request(
                    py,
                    bad_nym,
                    submit.request,
                    cc,
                    asn,
                    measurement_hash,
                    age_range,
                    min_msm,
                )
                .unwrap_err();
            assert!(matches!(err, OoniErr::DeserializationFailed { .. }));
        });
    }

    fn setup() -> (ThreadRng, UserState, ServerState) {
        let mut rng = thread_rng();
        let server = ServerState::new(&mut rng);
        let pp = server.public_parameters();
        let user = UserState::new(pp);

        (rng, user, server)
    }
}
