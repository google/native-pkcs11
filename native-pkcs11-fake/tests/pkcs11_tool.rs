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

//! Runs OpenSC's pkcs11-tool against the fake module and compares its output to
//! golden files. Regenerate them with `UPDATE_GOLDENFILES=1`.

use std::{env::consts::DLL_SUFFIX, io::Write, path::PathBuf, process::Command};

use goldenfile::Mint;

#[test]
#[ignore = "requires OpenSC's pkcs11-tool"]
fn pkcs11_tool() {
    let mut mint = Mint::new("tests/goldens/pkcs11-tool");
    let module = build_module();

    for (name, arg, expect_success) in [
        ("show_info", "--show-info", true),
        ("list_slots", "--list-slots", true),
        ("list_token_slots", "--list-token-slots", true),
        ("list_mechanisms", "--list-mechanisms", true),
        ("list_objects", "--list-objects", true),
        // Interfaces are a PKCS #11 3.0 feature that the module does not
        // expose.
        ("list_interfaces", "--list-interfaces", false),
    ] {
        let output = Command::new("pkcs11-tool")
            .arg("--module")
            .arg(&module)
            .arg(arg)
            .output()
            .expect("run pkcs11-tool");
        assert_eq!(
            output.status.success(),
            expect_success,
            "pkcs11-tool {arg} exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        mint.new_goldenfile(format!("{name}.stdout.txt"))
            .unwrap()
            .write_all(&output.stdout)
            .unwrap();
        mint.new_goldenfile(format!("{name}.stderr.txt"))
            .unwrap()
            .write_all(&output.stderr)
            .unwrap();
    }
}

/// Builds the fake module and returns its path.
fn build_module() -> PathBuf {
    let output = Command::new(env!("CARGO"))
        .args(["build", "--lib", "--message-format=json"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run cargo build");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|message| message["target"]["name"] == "native_pkcs11_fake")
        .flat_map(|message| message["filenames"].as_array().cloned().unwrap_or_default())
        .filter_map(|filename| filename.as_str().map(PathBuf::from))
        .find(|filename| filename.to_string_lossy().ends_with(DLL_SUFFIX))
        .expect("cdylib artifact")
}
