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

//! A PKCS #11 module with an in-memory backend, for testing. Not published, so
//! the fake cannot be built into the native-pkcs11 module.

use std::{
    ptr::addr_of_mut,
    sync::{Arc, Mutex},
};

use native_pkcs11::FUNC_LIST;
use native_pkcs11_traits::{
    Backend,
    Certificate,
    DigestType,
    KeyAlgorithm,
    KeySearchOptions,
    PrivateKey,
    PublicKey,
    Result,
    SignatureAlgorithm,
};
use p256::ecdsa::{
    Signature,
    SigningKey,
    VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use pkcs11_sys::{CK_FUNCTION_LIST_PTR_PTR, CK_RV, CKR_ARGUMENTS_BAD, CKR_OK};
use rsa::{
    Generate,
    Pkcs1v15Sign,
    PrivateKey as RsaPrivateKey,
    PublicKey as RsaPublicKey,
    pkcs1::EncodeRsaPublicKey,
    pss::Pss,
    traits::PublicKeyParts,
};
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

static KEYS: Mutex<Vec<Arc<FakePrivateKey>>> = Mutex::new(Vec::new());

#[allow(non_snake_case)]
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(ppFunctionList: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    if ppFunctionList.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    native_pkcs11_traits::register_backend(Box::new(FakeBackend));
    unsafe { *ppFunctionList = addr_of_mut!(FUNC_LIST) };
    CKR_OK
}

pub struct FakeBackend;

impl Backend for FakeBackend {
    fn name(&self) -> String {
        "native-pkcs11 fake backend".into()
    }

    fn find_all_certificates(&self) -> Result<Vec<Box<dyn Certificate>>> {
        Ok(vec![])
    }

    fn find_private_key(&self, query: KeySearchOptions) -> Result<Option<Arc<dyn PrivateKey>>> {
        Ok(find(&query).map(|key| key as _))
    }

    fn find_public_key(&self, query: KeySearchOptions) -> Result<Option<Box<dyn PublicKey>>> {
        Ok(find(&query).map(|key| Box::new(key.public_key()) as _))
    }

    fn find_all_private_keys(&self) -> Result<Vec<Arc<dyn PrivateKey>>> {
        Ok(KEYS.lock().unwrap().iter().map(|key| key.clone() as _).collect())
    }

    fn find_all_public_keys(&self) -> Result<Vec<Arc<dyn PublicKey>>> {
        Ok(KEYS.lock().unwrap().iter().map(|key| Arc::new(key.public_key()) as _).collect())
    }

    fn generate_key(
        &self,
        algorithm: KeyAlgorithm,
        label: Option<&str>,
    ) -> Result<Arc<dyn PrivateKey>> {
        let key = match algorithm {
            KeyAlgorithm::Ecc => Key::Ecc(SigningKey::generate()),
            KeyAlgorithm::Rsa => Key::Rsa(RsaPrivateKey::new(&mut rand::rng(), 2048)?),
        };
        let key = Arc::new(FakePrivateKey { label: label.unwrap_or_default().into(), key });
        KEYS.lock().unwrap().push(key.clone());
        Ok(key)
    }
}

fn find(query: &KeySearchOptions) -> Option<Arc<FakePrivateKey>> {
    KEYS.lock()
        .unwrap()
        .iter()
        .find(|key| match query {
            KeySearchOptions::Id(id) => key.public_key().id == *id,
            KeySearchOptions::Label(label) => key.label == *label,
        })
        .cloned()
}

fn delete(id: &[u8]) {
    KEYS.lock().unwrap().retain(|key| key.public_key().id != id);
}

enum Key {
    Ecc(SigningKey),
    Rsa(RsaPrivateKey),
}

struct FakePrivateKey {
    label: String,
    key: Key,
}

impl FakePrivateKey {
    fn public_key(&self) -> FakePublicKey {
        let (key, der) = match &self.key {
            Key::Ecc(key) => {
                let key = *key.verifying_key();
                (PubKey::Ecc(key), key.to_sec1_bytes().to_vec())
            }
            Key::Rsa(key) => {
                let key = key.to_public_key();
                let der = key.to_pkcs1_der().unwrap().into_vec();
                (PubKey::Rsa(key), der)
            }
        };
        FakePublicKey { id: Sha1::digest(&der).to_vec(), label: self.label.clone(), der, key }
    }
}

impl PrivateKey for FakePrivateKey {
    fn id(&self) -> Vec<u8> {
        self.public_key().id
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn sign(&self, algorithm: &SignatureAlgorithm, data: &[u8]) -> Result<Vec<u8>> {
        match (&self.key, algorithm) {
            (Key::Ecc(key), SignatureAlgorithm::Ecdsa) => {
                let signature: Signature = key.sign_prehash(data)?;
                Ok(signature.to_bytes().to_vec())
            }
            (Key::Rsa(key), algorithm) => {
                let rng = &mut rand::rng();
                Ok(match algorithm {
                    SignatureAlgorithm::RsaPkcs1v15Raw => {
                        key.sign(Pkcs1v15Sign::new_unprefixed(), data)?
                    }
                    SignatureAlgorithm::RsaPkcs1v15Sha1 => {
                        key.sign(Pkcs1v15Sign::new::<Sha1>(), &Sha1::digest(data))?
                    }
                    SignatureAlgorithm::RsaPkcs1v15Sha256 => {
                        key.sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(data))?
                    }
                    SignatureAlgorithm::RsaPkcs1v15Sha384 => {
                        key.sign(Pkcs1v15Sign::new::<Sha384>(), &Sha384::digest(data))?
                    }
                    SignatureAlgorithm::RsaPkcs1v15Sha512 => {
                        key.sign(Pkcs1v15Sign::new::<Sha512>(), &Sha512::digest(data))?
                    }
                    SignatureAlgorithm::RsaPss {
                        digest,
                        mask_generation_function,
                        salt_length,
                    } if digest == mask_generation_function => {
                        // The salt comes from the caller's
                        // CK_RSA_PKCS_PSS_PARAMS and is allocated before rsa
                        // checks it against the modulus.
                        let salt_length = usize::try_from(*salt_length)
                            .ok()
                            .filter(|salt_length| *salt_length <= key.size())
                            .ok_or_else(|| format!("invalid PSS salt length {salt_length}"))?;
                        match digest {
                            DigestType::Sha1 => key.sign_with_rng(
                                rng,
                                Pss::<Sha1>::new_with_salt(salt_length),
                                data,
                            ),
                            DigestType::Sha224 => key.sign_with_rng(
                                rng,
                                Pss::<Sha224>::new_with_salt(salt_length),
                                data,
                            ),
                            DigestType::Sha256 => key.sign_with_rng(
                                rng,
                                Pss::<Sha256>::new_with_salt(salt_length),
                                data,
                            ),
                            DigestType::Sha384 => key.sign_with_rng(
                                rng,
                                Pss::<Sha384>::new_with_salt(salt_length),
                                data,
                            ),
                            DigestType::Sha512 => key.sign_with_rng(
                                rng,
                                Pss::<Sha512>::new_with_salt(salt_length),
                                data,
                            ),
                        }?
                    }
                    _ => return Err(format!("unsupported algorithm {algorithm:?}").into()),
                })
            }
            _ => Err(format!("unsupported algorithm {algorithm:?}").into()),
        }
    }

    fn delete(&self) {
        delete(&self.id());
    }

    fn algorithm(&self) -> KeyAlgorithm {
        match self.key {
            Key::Ecc(_) => KeyAlgorithm::Ecc,
            Key::Rsa(_) => KeyAlgorithm::Rsa,
        }
    }
}

#[derive(Debug)]
enum PubKey {
    Ecc(VerifyingKey),
    Rsa(RsaPublicKey),
}

#[derive(Debug)]
struct FakePublicKey {
    id: Vec<u8>,
    label: String,
    der: Vec<u8>,
    key: PubKey,
}

impl PublicKey for FakePublicKey {
    fn id(&self) -> Vec<u8> {
        self.id.clone()
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn to_der(&self) -> Vec<u8> {
        self.der.clone()
    }

    fn verify(&self, algorithm: &SignatureAlgorithm, data: &[u8], signature: &[u8]) -> Result<()> {
        match (&self.key, algorithm) {
            (PubKey::Ecc(key), SignatureAlgorithm::Ecdsa) => {
                Ok(key.verify_prehash(data, &Signature::from_slice(signature)?)?)
            }
            (PubKey::Rsa(key), SignatureAlgorithm::RsaPkcs1v15Raw) => {
                Ok(key.verify(Pkcs1v15Sign::new_unprefixed(), data, signature)?)
            }
            (PubKey::Rsa(key), SignatureAlgorithm::RsaPkcs1v15Sha256) => {
                Ok(key.verify(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(data), signature)?)
            }
            _ => Err(format!("unsupported algorithm {algorithm:?}").into()),
        }
    }

    // The public key is derived from the private key, so it cannot be deleted
    // on its own.
    fn delete(self: Box<Self>) {}

    fn algorithm(&self) -> KeyAlgorithm {
        match self.key {
            PubKey::Ecc(_) => KeyAlgorithm::Ecc,
            PubKey::Rsa(_) => KeyAlgorithm::Rsa,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() -> Result<()> {
        for (algorithm, signature_algorithm, data) in [
            (KeyAlgorithm::Ecc, SignatureAlgorithm::Ecdsa, Sha256::digest(b"data").to_vec()),
            (KeyAlgorithm::Rsa, SignatureAlgorithm::RsaPkcs1v15Sha256, b"data".to_vec()),
        ] {
            let label = format!("fake {algorithm:?}");
            let key = FakeBackend.generate_key(algorithm, Some(&label))?;
            let signature = key.sign(&signature_algorithm, &data)?;
            let public_key = FakeBackend.find_public_key(KeySearchOptions::Label(label))?.unwrap();
            public_key.verify(&signature_algorithm, &data, &signature)?;
            assert!(public_key.verify(&signature_algorithm, b"other", &signature).is_err());
            key.delete();
            assert!(FakeBackend.find_private_key(KeySearchOptions::Id(key.id()))?.is_none());
        }
        Ok(())
    }
}
