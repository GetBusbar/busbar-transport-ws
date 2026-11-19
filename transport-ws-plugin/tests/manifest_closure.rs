// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies no workspace manifest depends on another `busbar-*` plugin git repository
//! (only core's `busbar.git`).

use std::fs;
use std::path::Path;

fn git_urls(text: &str) -> Vec<String> {
    let in_key = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut urls = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        while let Some(at) = rest.find("git") {
            let bounded = !rest[..at].ends_with(in_key);
            rest = &rest[at + "git".len()..];
            let after = rest.strip_prefix(['"', '\'']).unwrap_or(rest).trim_start();
            let Some(value) = after.strip_prefix('=').map(str::trim_start) else {
                continue;
            };
            let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
                continue;
            };
            let Some(end) = value[1..].find(quote) else {
                continue;
            };
            if bounded {
                urls.push(value[1..=end].to_owned());
            }
            rest = &value[end + 2..];
        }
    }
    urls
}

fn repo_name(url: &str) -> &str {
    let last = url.trim_end_matches('/').rsplit('/').next().unwrap_or(url);
    last.strip_suffix(".git").unwrap_or(last)
}

#[test]
fn no_manifest_depends_on_another_plugin_repository() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let workspace = fs::read_to_string(root.join("Cargo.toml")).expect("read workspace manifest");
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
fn every_spelling_of_a_git_dependency_is_read() {
    let url = "https://github.com/GetBusbar/busbar-transport-http.git";
    for row in [
        format!("x = {{ git = \"{url}\" }}"),
        format!("x = {{ git=\"{url}\" }}"),
        format!("x = {{ git  = \"{url}\" }}"),
        format!("x = {{ git = '{url}' }}"),
        format!("x = {{ \"git\" = \"{url}\" }}"),
    ] {
        assert_eq!(git_urls(&row), [url], "{row}");
    }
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
