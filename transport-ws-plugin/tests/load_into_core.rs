// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LOAD TEST: core's published, green binary (`BUSBAR_BIN` at `.busbar-ref`, never rebuilt)
//! admits this plugin. The cdylib is packed with core's published packer, dropped in a real
//! `plugins.dir`, and core's own `busbar --list-plugins` examines it: the archive, the manifest, the
//! library digest, the ABI and the trust gate all run in the real host. A tampered archive must be
//! refused by the same command, so the pass is not a no-op.
//!
//! This is core's admission, store-free. `--validate` and a full boot also require a store plugin
//! (core's published binary links none), and a plugin relies only on core, so neither is used
//! here: the booted-listener case belongs to the QA integration suite (GetBusbar/busbar #217).
//! Everything else about this transport is tested in this repo, against its own library.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The test-only first-party signing key (`busbar-plugin-pack keygen`), never the release key.
const TEST_SIGNING_KEY: &str = "290f2453f236650ab21b85a95d49b9dab088518e829e4d524b01e441636ab327";

const ARCHIVE: &str = "busbar-transport-ws.tar.gz";

fn named_binary(var: &str) -> PathBuf {
    let path = std::env::var_os(var).unwrap_or_else(|| {
        panic!("{var} is unset: plugin CI exports core's published binary at .busbar-ref")
    });
    PathBuf::from(path)
        .canonicalize()
        .unwrap_or_else(|e| panic!("{var} does not name a binary ({e})"))
}

/// This plugin's library file name on the host platform (a plain cdylib named after the crate).
fn library_filename() -> &'static str {
    if cfg!(target_os = "macos") {
        "libbusbar_transport_ws_plugin.dylib"
    } else if cfg!(windows) {
        "busbar_transport_ws_plugin.dll"
    } else {
        "libbusbar_transport_ws_plugin.so"
    }
}

fn cdylib() -> PathBuf {
    let path = match std::env::var_os("BUSBAR_PLUGIN_CDYLIB") {
        Some(path) => PathBuf::from(path),
        None => std::env::current_exe()
            .expect("test executable")
            .parent()
            .and_then(Path::parent)
            .expect("Cargo profile directory")
            .join(library_filename()),
    };
    assert!(
        path.is_absolute() && path.is_file(),
        "the freshly built cdylib is missing at {}",
        path.display()
    );
    path
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Scratch {
    let dir = std::env::temp_dir().join(format!(
        "busbar-ws-load-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("plugins")).expect("scratch directory");
    Scratch(dir)
}

/// This plugin's archive, packed by core's published packer into `plugins`.
fn pack(plugins: &Path) -> PathBuf {
    let out = plugins.join(ARCHIVE);
    let status = Command::new(named_binary("BUSBAR_PLUGIN_PACK_BIN"))
        .arg("pack")
        .arg("--lib")
        .arg(cdylib())
        .args([
            "--name",
            "busbar-transport-ws",
            "--alias",
            "ws",
            "--kind",
            "transport",
            "--version",
            env!("CARGO_PKG_VERSION"),
            "--publisher",
            "busbar",
            "--description",
            "load test",
            "--license",
            "Apache-2.0",
            "--out",
        ])
        .arg(&out)
        .env("BUSBAR_SIGN_KEY", TEST_SIGNING_KEY)
        .status()
        .expect("run busbar-plugin-pack");
    assert!(status.success(), "packing the plugin must succeed");
    out
}

/// `busbar --list-plugins` over a minimal config whose plugins directory is `plugins`: the
/// command's whole output and this archive's row, split into columns.
fn list(work: &Path, plugins: &Path) -> (String, Vec<String>) {
    // Core reads the providers catalog beside the config; an empty one is a valid catalog.
    std::fs::write(work.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let config = work.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "store: {{ module: memory }}\nplugins:\n  enabled: true\n  dir: {}\n  trust:\n    allow_unsigned: true\n",
            plugins.display()
        ),
    )
    .expect("write config.yaml");
    let output = Command::new(named_binary("BUSBAR_BIN"))
        .arg("--list-plugins")
        .env("BUSBAR_CONFIG", &config)
        .env("BUSBAR_STATE_FILE", "")
        .output()
        .expect("run busbar --list-plugins");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "busbar --list-plugins: {said}");
    assert!(
        said.contains("(plugins.enabled: true)"),
        "core read this config, not its default plugins block: {said}"
    );
    let row = said
        .lines()
        .find(|line| line.contains(ARCHIVE))
        .unwrap_or_else(|| panic!("the archive is listed: {said}"))
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    (said, row)
}

#[test]
fn core_admits_the_dropped_in_plugin() {
    let work = scratch();
    let plugins = work.0.join("plugins");
    pack(&plugins);

    let (said, row) = list(&work.0, &plugins);
    for column in ["busbar-transport-ws", "ws", "transport", "ready"] {
        assert!(
            row.iter().any(|c| c == column),
            "core admits the ws transport ({column}): {row:?}\n{said}"
        );
    }
}

#[test]
fn core_refuses_a_tampered_archive() {
    let work = scratch();
    let plugins = work.0.join("plugins");
    let archive = pack(&plugins);
    let mut bytes = std::fs::read(&archive).expect("archive");
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    std::fs::write(&archive, bytes).expect("tamper with the archive");

    let (said, row) = list(&work.0, &plugins);
    assert!(
        !row.iter().any(|c| c == "ready"),
        "core must refuse an archive whose bytes were changed after packing: {row:?}\n{said}"
    );
}

/// The SHA-256 of the library inside the packed archive, read by the system `tar` (the member that
/// is this plugin's library file).
fn packed_library_sha256(archive: &Path) -> String {
    use sha2::{Digest, Sha256};
    let listing = Command::new("tar")
        .arg("-tzf")
        .arg(archive)
        .output()
        .expect("run tar -tzf");
    assert!(listing.status.success(), "list the packed archive");
    let listing = String::from_utf8_lossy(&listing.stdout).into_owned();
    let member = listing
        .lines()
        .find(|name| {
            [".so", ".dylib", ".dll"]
                .iter()
                .any(|ext| name.ends_with(ext))
        })
        .unwrap_or_else(|| panic!("the archive holds one library: {listing}"))
        .to_owned();
    let bytes = Command::new("tar")
        .arg("-xzOf")
        .arg(archive)
        .arg(&member)
        .output()
        .expect("run tar -xzOf");
    assert!(bytes.status.success(), "extract {member} from the archive");
    Sha256::digest(&bytes.stdout)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The library core admits is the one that was built for the suite: the packed archive's library
/// hashes to what CI recorded when it built that library, before any later build could overwrite
/// it (SDK-SAFE-TEST-HOST 10.4 item 1). A file is never compared with itself: the recorded hash
/// comes from the environment.
#[test]
fn the_packed_library_is_the_one_built_for_the_suite() {
    let recorded = std::env::var("BUSBAR_PLUGIN_CDYLIB_SHA256").unwrap_or_else(|_| {
        panic!("BUSBAR_PLUGIN_CDYLIB_SHA256 is unset: plugin CI records it when it builds the suite library")
    });
    let work = scratch();
    let plugins = work.0.join("plugins");
    let archive = pack(&plugins);
    assert_eq!(
        packed_library_sha256(&archive),
        recorded.trim(),
        "the packed library is not the library built for the suite"
    );
}
