// Copyright 2022 Google LLC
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

use security_framework::{
    item::{ItemSearchOptions, Location},
    os::macos::keychain::SecKeychain,
};

use crate::Result;

fn keychain() -> Result<Option<SecKeychain>> {
    match std::env::var("NATIVE_PKCS11_KEYCHAIN_PATH") {
        Ok(path) => Ok(Some(SecKeychain::open(path)?)),
        #[cfg(any(test, feature = "test-keychain"))]
        Err(_) => Ok(Some(test_keychain()?)),
        #[cfg(not(any(test, feature = "test-keychain")))]
        Err(_) => Ok(None),
    }
}

/// Avoids keychain password prompts during tests.
#[cfg(any(test, feature = "test-keychain"))]
fn test_keychain() -> Result<SecKeychain> {
    use std::{path::PathBuf, sync::OnceLock};

    use security_framework::os::macos::keychain::CreateOptions;

    static PATH: OnceLock<PathBuf> = OnceLock::new();
    let path = PATH.get_or_init(|| {
        let path = std::env::temp_dir()
            .join(format!("native-pkcs11-test-{}.keychain", std::process::id()));
        CreateOptions::new().password("").create(&path).expect("create test keychain");
        path
    });
    Ok(SecKeychain::open(path)?)
}

pub(crate) fn location() -> Result<Location> {
    match keychain()? {
        Some(keychain) => Ok(Location::FileKeychain(keychain)),
        None => Ok(Location::DefaultFileKeychain),
    }
}

pub fn item_search_options() -> Result<ItemSearchOptions> {
    let mut opts = ItemSearchOptions::new();
    if let Some(keychain) = keychain()? {
        opts.keychains(&[keychain]);
    }
    Ok(opts)
}
