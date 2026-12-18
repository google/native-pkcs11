// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Property tests for the C_Sign* output buffer convention.

use std::{
    ptr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use native_pkcs11_core::object::Object;
use native_pkcs11_traits::{KeyAlgorithm, PrivateKey, SignatureAlgorithm};
use pkcs11_sys::*;
use proptest::{prelude::*, test_runner::RngSeed};
use serial_test::serial;

use crate::{
    C_CloseSession,
    C_Finalize,
    C_Initialize,
    C_OpenSession,
    C_Sign,
    C_SignFinal,
    C_SignInit,
    C_SignUpdate,
    SLOT_ID,
    sessions,
    tests::test_init,
};

const MIN_LEN: usize = 64;
const MAX_LEN: usize = 72;

static NEXT_KEY_ID: AtomicU64 = AtomicU64::new(1);

/// Returns signatures of varying length, like DER-encoded ECDSA, and counts
/// sign calls. The first byte of each signature is a checksum of the data.
struct VariableLengthKey {
    id: u64,
    lengths: Vec<usize>,
    calls: Arc<AtomicUsize>,
}

fn checksum(data: &[u8]) -> u8 {
    data.iter().fold(0x5a, |acc: u8, b| acc.wrapping_mul(31).wrapping_add(*b))
}

impl PrivateKey for VariableLengthKey {
    fn id(&self) -> Vec<u8> {
        self.id.to_be_bytes().to_vec()
    }

    fn label(&self) -> String {
        format!("variable-length-{}", self.id)
    }

    fn sign(
        &self,
        _algorithm: &SignatureAlgorithm,
        data: &[u8],
    ) -> native_pkcs11_traits::Result<Vec<u8>> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        let mut signature = vec![0xab; self.lengths[n % self.lengths.len()]];
        signature[0] = checksum(data);
        Ok(signature)
    }

    fn delete(&self) {}

    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Rsa
    }
}

#[derive(Debug, Clone, Copy)]
enum Buf {
    Null,
    /// One byte shorter than the last reported length.
    Short,
    /// The last reported length.
    Exact,
    Large,
}

#[derive(Debug, Clone)]
enum Op {
    Init,
    Update(Vec<u8>),
    Final(Buf),
    Sign(Vec<u8>, Buf),
}

#[derive(Default)]
struct Model {
    active: bool,
    payload: Option<Vec<u8>>,
    // A caller passes the same data to each C_Sign call in an operation, and
    // does not call C_SignUpdate after C_SignFinal.
    sign_data: Option<Vec<u8>>,
    finishing: bool,
    reported: Option<usize>,
    calls_at_start: usize,
}

fn run(ops: &[Op], lengths: Vec<usize>) -> Result<(), TestCaseError> {
    let calls = Arc::new(AtomicUsize::new(0));
    let key = Arc::new(VariableLengthKey {
        id: NEXT_KEY_ID.fetch_add(1, Ordering::SeqCst),
        lengths,
        calls: calls.clone(),
    });
    let key_h = sessions::OBJECT_STORE.lock().unwrap().insert(Object::PrivateKey(key));
    let mut session_h = CK_INVALID_HANDLE;
    prop_assert_eq!(
        unsafe {
            C_OpenSession(SLOT_ID, CKF_SERIAL_SESSION, ptr::null_mut(), None, &mut session_h)
        },
        CKR_OK
    );

    let mut model = Model::default();
    let result = ops.iter().try_for_each(|op| {
        match op {
            Op::Init if !model.active => {
                let mut mechanism = CK_MECHANISM {
                    mechanism: CKM_SHA256_RSA_PKCS,
                    pParameter: ptr::null_mut(),
                    ulParameterLen: 0,
                };
                prop_assert_eq!(unsafe { C_SignInit(session_h, &mut mechanism, key_h) }, CKR_OK);
                model = Model {
                    active: true,
                    calls_at_start: calls.load(Ordering::SeqCst),
                    ..Default::default()
                };
            }
            Op::Update(part) if model.active && !model.finishing => {
                let mut part = part.clone();
                prop_assert_eq!(
                    unsafe { C_SignUpdate(session_h, part.as_mut_ptr(), part.len() as CK_ULONG) },
                    CKR_OK
                );
                model.payload.get_or_insert_with(Vec::new).extend_from_slice(&part);
            }
            Op::Final(buf) | Op::Sign(_, buf) => {
                let data = match op {
                    Op::Sign(data, _) if model.active => {
                        Some(model.sign_data.get_or_insert_with(|| data.clone()).clone())
                    }
                    Op::Sign(data, _) => Some(data.clone()),
                    _ => None,
                };
                model.finishing |= data.is_none();
                let signed = data.clone().or_else(|| model.payload.clone()).unwrap_or_default();

                let buf_len = match buf {
                    Buf::Null => None,
                    Buf::Short => Some(model.reported.map_or(1, |r| r - 1)),
                    Buf::Exact => Some(model.reported.unwrap_or(MAX_LEN)),
                    Buf::Large => Some(4 * MAX_LEN),
                };
                let mut out = vec![0; buf_len.unwrap_or(0)];
                let out_ptr = if buf_len.is_some() { out.as_mut_ptr() } else { ptr::null_mut() };
                let mut len = buf_len.unwrap_or(0) as CK_ULONG;
                let rv = match data {
                    Some(mut d) => unsafe {
                        C_Sign(session_h, d.as_mut_ptr(), d.len() as CK_ULONG, out_ptr, &mut len)
                    },
                    None => unsafe { C_SignFinal(session_h, out_ptr, &mut len) },
                };

                if !model.active {
                    prop_assert_ne!(rv, CKR_OK, "{:?} succeeded with no operation", op);
                    return Ok(());
                }
                let sign_calls = calls.load(Ordering::SeqCst) - model.calls_at_start;
                prop_assert!(sign_calls <= 1, "{:?}: signed {} times", op, sign_calls);
                if let (Buf::Exact, Some(reported)) = (buf, model.reported) {
                    prop_assert_ne!(rv, CKR_BUFFER_TOO_SMALL, "{:?}: reported {}", op, reported);
                }
                prop_assert_ne!(rv, CKR_OPERATION_NOT_INITIALIZED, "{:?}: operation ended", op);

                match (rv, buf_len) {
                    (CKR_OK, None) | (CKR_BUFFER_TOO_SMALL, Some(_)) => {
                        model.reported = Some(len as usize);
                    }
                    (CKR_OK, Some(_)) => {
                        prop_assert!((MIN_LEN..=MAX_LEN).contains(&(len as usize)));
                        prop_assert_eq!(out[0], checksum(&signed), "{:?}: wrong data", op);
                        model.active = false;
                    }
                    (rv, buf_len) => {
                        return Err(TestCaseError::fail(format!(
                            "{op:?}: unexpected rv {rv:#x} with buffer {buf_len:?}"
                        )));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    });

    prop_assert_eq!(C_CloseSession(session_h), CKR_OK);
    result
}

fn check(op: impl Strategy<Value = Op>) {
    test_init();
    assert_eq!(C_Initialize(ptr::null_mut()), CKR_OK);
    let config = ProptestConfig {
        cases: 512,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0),
        ..ProptestConfig::default()
    };
    let strategy =
        (proptest::collection::vec(op, 1..24), proptest::collection::vec(MIN_LEN..=MAX_LEN, 1..4));
    let result = proptest::test_runner::TestRunner::new(config)
        .run(&strategy, |(ops, lengths)| run(&ops, lengths));
    assert_eq!(C_Finalize(ptr::null_mut()), CKR_OK);
    result.unwrap();
}

fn data() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 1..8)
}

fn buf() -> impl Strategy<Value = Buf> {
    prop_oneof![Just(Buf::Null), Just(Buf::Short), Just(Buf::Exact), Just(Buf::Large)]
}

#[test]
#[serial]
fn sign_final_query_length() {
    check(prop_oneof![
        1 => Just(Op::Init),
        2 => data().prop_map(Op::Update),
        3 => prop_oneof![Just(Buf::Null), Just(Buf::Exact)].prop_map(Op::Final),
    ]);
}

#[test]
#[serial]
fn sign_final() {
    check(prop_oneof![
        1 => Just(Op::Init),
        2 => data().prop_map(Op::Update),
        3 => buf().prop_map(Op::Final),
    ]);
}

#[test]
#[serial]
fn sign() {
    check(prop_oneof![
        1 => Just(Op::Init),
        3 => (data(), buf()).prop_map(|(d, b)| Op::Sign(d, b)),
    ]);
}
