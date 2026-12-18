// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A transport knows only how to talk to core: its manifests name no other plugin's repository. The only
//! `busbar-*` source a manifest of this workspace may fetch from git is core itself (`.../busbar.git`, the
//! SDK `busbar-plugin-sdk`); a helper two plugins share lives in that SDK, never in
//! one plugin's repository for another to depend on.

use std::fs;
use std::path::Path;

/// Every `git = "<url>"` value in one manifest.
fn git_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        while let Some(at) = rest.find("git = \"") {
            let after = &rest[at + "git = \"".len()..];
            let Some(end) = after.find('"') else { break };
            urls.push(after[..end].to_owned());
            rest = &after[end..];
        }
    }
    urls
}

/// The repository name of a git url: its last path segment without `.git`.
fn repo_name(url: &str) -> &str {
    let last = url.trim_end_matches('/').rsplit('/').next().unwrap_or(url);
    last.strip_suffix(".git").unwrap_or(last)
}

#[test]
fn no_manifest_depends_on_another_plugin_repository() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let workspace = fs::read_to_string(root.join("Cargo.toml")).expect("read workspace manifest");
    // The workspace lists literal member paths. Fail on unsupported syntax rather than skipping it.
    let members = workspace
        .split_once("\n[workspace]")
        .expect("workspace table")
        .1
        .split_once("\nmembers = [")
        .expect("workspace members")
        .1
        .split_once(']')
        .expect("end of member list")
        .0
        .trim()
        .trim_end_matches(',');
    let members: Vec<String> =
        sonic_rs::from_str(&format!("[{members}]")).expect("literal workspace member paths");
    assert!(!members.is_empty(), "expected workspace members");
    let manifests = std::iter::once(root.join("Cargo.toml")).chain(
        members
            .iter()
            .map(|path| root.join(path).join("Cargo.toml")),
    );
    let mut offending = Vec::new();
    for manifest in manifests {
        let text = fs::read_to_string(&manifest)
            .unwrap_or_else(|err| panic!("{}: {err}", manifest.display()));
        for url in git_urls(&text) {
            let name = repo_name(&url);
            if name.starts_with("busbar-") {
                offending.push(format!("{}: {url}", manifest.display()));
            }
        }
    }
    assert!(
        offending.is_empty(),
        "a manifest depends on another plugin's repository (the SDK is core's `busbar.git`):\n{}",
        offending.join("\n")
    );
}

#[test]
fn a_repository_name_is_its_last_segment() {
    assert_eq!(
        repo_name("https://github.com/GetBusbar/busbar.git"),
        "busbar"
    );
    assert_eq!(
        repo_name("https://github.com/GetBusbar/busbar-transport-http.git"),
        "busbar-transport-http"
    );
}
