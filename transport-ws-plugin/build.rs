// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compile-time zero-shadow-crypto gate: fails the build if banned crypto or TLS crates appear
//! in direct/transitive dependencies or production `src/` imports.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const BANNED_CRYPTO: &[&str] = &[
    "rustls",
    "rustls-webpki",
    "tokio-rustls",
    "hyper-rustls",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl",
    "openssl-sys",
    "native-tls",
    "boring",
    "boring-sys",
    "libsodium-sys",
    "sodiumoxide",
    "sha1",
    "sha2",
    "sha3",
    "md-5",
    "md5",
    "hmac",
    "aes",
    "aes-gcm",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "digest",
    "hkdf",
    "pbkdf2",
    "p256",
    "p384",
    "p521",
    "rsa",
    "ed25519",
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "blake2",
    "blake3",
    "aead",
    "rcgen",
    "x509-parser",
    "str0m-aws-lc-rs",
    "str0m-rust-crypto",
    "str0m-openssl",
    "str0m-apple-crypto",
    "str0m-wincrypto",
];

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let pkg_name = env::var("CARGO_PKG_NAME").expect("CARGO_PKG_NAME");
    let include_dev = env::var("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV").as_deref() == Ok("1");

    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-env-changed=BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV");

    let manifest_path = manifest_dir.join("Cargo.toml");
    let manifest_text = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display()));
    let direct_deps = parse_manifest_deps(&manifest_text, include_dev);

    for dep in &direct_deps {
        if is_banned(dep) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{dep}' declared directly \
                 in {pkg_name}/Cargo.toml"
            );
        }
    }

    let lock_path = find_lockfile(&manifest_dir).unwrap_or_else(|| {
        panic!(
            "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: no Cargo.lock at or above {}; the \
             transitive ban cannot be evaluated",
            manifest_dir.display()
        )
    });
    println!("cargo:rerun-if-changed={}", lock_path.display());
    let lock_text = fs::read_to_string(&lock_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", lock_path.display()));
    // Cargo.lock merges dev-dependencies into a package's own entry.
    let dev_only: BTreeSet<String> = if include_dev {
        BTreeSet::new()
    } else {
        parse_manifest_deps(&manifest_text, true)
            .difference(&direct_deps)
            .cloned()
            .collect()
    };
    check_lockfile_graph(&pkg_name, &direct_deps, &dev_only, &lock_text);

    let src_dir = manifest_dir.join("src");
    if src_dir.is_dir() {
        scan_source_tree(&src_dir);
    }
}

fn normalize_crate_name(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

fn is_banned(crate_name: &str) -> bool {
    let norm = normalize_crate_name(crate_name);
    BANNED_CRYPTO.contains(&norm.as_str())
}

fn is_banned_ident(ident: &str) -> bool {
    BANNED_CRYPTO.iter().any(|c| {
        c.len() == ident.len()
            && c.bytes()
                .zip(ident.bytes())
                .all(|(a, b)| a == b || (a == b'-' && b == b'_'))
    })
}

fn find_lockfile(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    for _ in 0..5 {
        let current = dir?;
        let candidate = current.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = current.parent();
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DepSection {
    Other,
    Table,
    Subtable,
}

fn classify_section(header: &str, include_dev: bool) -> (DepSection, Option<String>) {
    let trimmed = header.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') || trimmed.starts_with("[[") {
        return (DepSection::Other, None);
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let is_dev_table = inner == "dev-dependencies" || inner.ends_with(".dev-dependencies");
    let is_norm_table = inner == "dependencies"
        || inner == "build-dependencies"
        || inner.ends_with(".dependencies")
        || inner.ends_with(".build-dependencies");
    if is_norm_table || (include_dev && is_dev_table) {
        return (DepSection::Table, None);
    }
    for kind in ["dependencies.", "build-dependencies."] {
        if let Some((before, sub)) = inner.rsplit_once(kind) {
            if !before.is_empty() && !before.ends_with('.') {
                continue;
            }
            let name = sub.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() && !name.contains('.') {
                return (DepSection::Subtable, Some(name.to_owned()));
            }
        }
    }
    if include_dev {
        for prefix in ["dev-dependencies.", ".dev-dependencies."] {
            if let Some((_, sub)) = inner.rsplit_once(prefix) {
                let name = sub.trim().trim_matches('"').trim_matches('\'');
                if !name.is_empty() && !name.contains('.') {
                    return (DepSection::Subtable, Some(name.to_owned()));
                }
            }
        }
    }
    (DepSection::Other, None)
}

fn split_unquoted_dot(raw: &str) -> (&str, Option<&str>) {
    let mut quote: Option<u8> = None;
    let mut escape = false;
    for (idx, b) in raw.bytes().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        match quote {
            Some(q) => {
                if q == b'"' && b == b'\\' {
                    escape = true;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'.' => {
                    let rest = raw[idx + 1..].trim();
                    return (
                        raw[..idx].trim(),
                        (!rest.is_empty()).then_some(rest.trim_matches('"').trim_matches('\'')),
                    );
                }
                _ => {}
            },
        }
    }
    (raw, None)
}

fn extract_quoted_str(text: &str) -> Option<String> {
    let trimmed = text.trim_start();
    let quote = trimmed.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let body = &trimmed[1..];
    let end = body.find(quote)?;
    Some(body[..end].to_owned())
}

fn extract_quoted_value(text: &str, key: &str) -> Option<String> {
    let mut rest = text;
    while let Some(pos) = rest.find(key) {
        let before_ok = pos == 0
            || !rest[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        rest = &rest[pos + key.len()..];
        if !before_ok {
            continue;
        }
        let after_key = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
        let Some(after_eq) = after_key.trim_start().strip_prefix('=') else {
            continue;
        };
        let after_ws = after_eq.trim_start();
        let quote = after_ws.chars().next()?;
        if quote != '"' && quote != '\'' {
            continue;
        }
        let body = &after_ws[1..];
        let end = body.find(quote)?;
        return Some(body[..end].to_owned());
    }
    None
}

fn parse_manifest_deps(manifest: &str, include_dev: bool) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    let mut section = DepSection::Other;
    let mut pending_subtable: Option<String> = None;

    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if let Some(sub) = pending_subtable.take() {
                deps.insert(normalize_crate_name(&sub));
            }
            let (next_section, sub_name) = classify_section(line, include_dev);
            section = next_section;
            pending_subtable = sub_name;
            continue;
        }
        match section {
            DepSection::Other => {}
            DepSection::Subtable => {
                if let Some(pkg) = extract_quoted_value(line, "package") {
                    pending_subtable = Some(pkg);
                }
            }
            DepSection::Table => {
                if let Some((key, val)) = line.split_once('=') {
                    let raw_key = key.trim();
                    let (crate_key, subkey) = split_unquoted_dot(raw_key);
                    let key_name = crate_key.trim().trim_matches('"').trim_matches('\'');
                    if key_name.is_empty() {
                        continue;
                    }
                    let real_name = if subkey == Some("package") {
                        extract_quoted_str(val).unwrap_or_else(|| key_name.to_owned())
                    } else {
                        extract_quoted_value(val, "package").unwrap_or_else(|| key_name.to_owned())
                    };
                    deps.insert(normalize_crate_name(&real_name));
                }
            }
        }
    }
    if let Some(sub) = pending_subtable {
        deps.insert(normalize_crate_name(&sub));
    }
    deps
}

fn parse_lockfile_adj(lock_text: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut in_deps = false;

    for raw_line in lock_text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            current_name = None;
            in_deps = false;
            continue;
        }
        if current_name.is_none() {
            current_name = line
                .strip_prefix("name = \"")
                .and_then(|rest| rest.find('"').map(|end| normalize_crate_name(&rest[..end])));
            continue;
        }
        if let Some(rest) = line.strip_prefix("dependencies = [") {
            if let Some(pkg) = current_name.as_ref() {
                let entry = adj.entry(pkg.clone()).or_default();
                for item in rest.split('"').skip(1).step_by(2) {
                    if let Some(dep_name) = item.split_whitespace().next() {
                        entry.insert(normalize_crate_name(dep_name));
                    }
                }
            }
            in_deps = !rest.contains(']');
            continue;
        }
        if in_deps {
            if let Some(pkg) = current_name.as_ref() {
                let entry = adj.entry(pkg.clone()).or_default();
                for item in line.split('"').skip(1).step_by(2) {
                    if let Some(dep_name) = item.split_whitespace().next() {
                        entry.insert(normalize_crate_name(dep_name));
                    }
                }
            }
            if line.contains(']') {
                in_deps = false;
            }
        }
    }
    adj
}

fn check_lockfile_graph(
    pkg_name: &str,
    direct_deps: &BTreeSet<String>,
    dev_only: &BTreeSet<String>,
    lock_text: &str,
) {
    let adj = parse_lockfile_adj(lock_text);
    let mut visited = BTreeSet::new();
    let mut parent: BTreeMap<String, String> = BTreeMap::new();
    let mut queue = VecDeque::new();

    // A rename inherited from the workspace table names its real crate only in the lock entry.
    let own = adj.get(&normalize_crate_name(pkg_name));
    let locked = own
        .into_iter()
        .flatten()
        .filter(|name| !dev_only.contains(*name));
    for dep in direct_deps.iter().chain(locked) {
        if visited.insert(dep.clone()) {
            parent.insert(dep.clone(), pkg_name.to_owned());
            queue.push_back(dep.clone());
        }
    }

    while let Some(cur) = queue.pop_front() {
        if is_banned(&cur) {
            let mut chain = vec![cur.clone()];
            let mut node = cur.as_str();
            while let Some(prev) = parent.get(node) {
                chain.push(prev.clone());
                node = prev.as_str();
            }
            chain.reverse();
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{cur}' reachable via {}",
                chain.join(" -> ")
            );
        }
        if let Some(neighbors) = adj.get(&cur) {
            for next in neighbors {
                if visited.insert(next.clone()) {
                    parent.insert(next.clone(), cur.clone());
                    queue.push_back(next.clone());
                }
            }
        }
    }
}

fn scan_source_tree(dir: &Path) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("tests") {
                continue;
            }
            scan_source_tree(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            scan_source_file(&path);
        }
    }
}

#[derive(Default)]
struct ScanState {
    block: usize,
    in_str: bool,
    raw_hashes: Option<usize>,
}

/// Blanks comments, strings and char literals while carrying multi-line state across lines.
fn strip_comments_and_strings(line: &str, state: &mut ScanState) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut prev_ident = false;
    while let Some(ch) = chars.next() {
        if let Some(hashes) = state.raw_hashes {
            if ch == '"' {
                let mut look = chars.clone();
                let mut matched = 0;
                while matched < hashes && look.next() == Some('#') {
                    matched += 1;
                }
                if matched == hashes {
                    for _ in 0..hashes {
                        chars.next();
                    }
                    state.raw_hashes = None;
                    out.push(' ');
                    prev_ident = false;
                }
            }
            continue;
        }
        if state.in_str {
            if ch == '\\' {
                let _ = chars.next();
            } else if ch == '"' {
                state.in_str = false;
                out.push(' ');
                prev_ident = false;
            }
            continue;
        }
        if state.block > 0 {
            let next = chars.peek().copied();
            if ch == '/' && next == Some('*') {
                chars.next();
                state.block += 1;
            } else if ch == '*' && next == Some('/') {
                chars.next();
                state.block -= 1;
                out.push(' ');
                prev_ident = false;
            }
            continue;
        }
        let next = chars.peek().copied();
        if ch == '/' && next == Some('/') {
            break;
        }
        if ch == '/' && next == Some('*') {
            chars.next();
            state.block += 1;
            continue;
        }
        if !prev_ident && (ch == 'r' || ch == 'b' || ch == 'c') {
            let mut look = chars.clone();
            let prefix_r = if ch == 'r' {
                true
            } else if look.peek() == Some(&'r') {
                look.next();
                true
            } else {
                false
            };
            if prefix_r {
                let mut hashes = 0usize;
                while look.peek() == Some(&'#') {
                    look.next();
                    hashes += 1;
                }
                if look.peek() == Some(&'"') {
                    if ch != 'r' {
                        chars.next();
                    }
                    for _ in 0..hashes {
                        chars.next();
                    }
                    chars.next();
                    state.raw_hashes = Some(hashes);
                    out.push(' ');
                    prev_ident = false;
                    continue;
                }
            }
        }
        if ch == '\'' {
            // Anything else after the quote is a lifetime or a label.
            let mut look = chars.clone();
            match (look.next(), look.next()) {
                (Some('\\'), Some(_)) => {
                    chars.next();
                    chars.next();
                    for c in chars.by_ref() {
                        if c == '\'' {
                            break;
                        }
                    }
                    out.push(' ');
                    prev_ident = false;
                    continue;
                }
                (Some(_), Some('\'')) => {
                    chars.next();
                    chars.next();
                    out.push(' ');
                    prev_ident = false;
                    continue;
                }
                _ => {}
            }
        }
        if ch == '"' {
            state.in_str = true;
            out.push(' ');
            prev_ident = false;
            continue;
        }
        prev_ident = ch.is_ascii_alphanumeric() || ch == '_';
        out.push(ch);
    }
    out
}

/// Walks one line of a `cfg(test)` item; returns the offset just past the item once it ends.
fn skip_test_item(code: &str, depth: &mut usize) -> Option<usize> {
    for (at, ch) in code.char_indices() {
        match ch {
            '(' | '[' | '{' => *depth += 1,
            ')' | ']' => *depth = depth.saturating_sub(1),
            '}' if *depth == 0 => return Some(at),
            '}' => {
                *depth -= 1;
                if *depth == 0 {
                    return Some(at + 1);
                }
            }
            ';' if *depth == 0 => return Some(at + 1),
            _ => {}
        }
    }
    (*depth == 0 && code.trim_end().ends_with(',')).then_some(code.len())
}

fn scan_source_file(path: &Path) {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut state = ScanState::default();
    let mut in_test_item = false;
    let mut depth: usize = 0;

    for (idx, raw_line) in text.lines().enumerate() {
        let code = strip_comments_and_strings(raw_line, &mut state);
        let mut rest = code.as_str();

        if !in_test_item {
            let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.starts_with("#[cfg(test)]") || compact.starts_with("#[cfg(all(test,") {
                in_test_item = true;
                depth = 0;
            }
        }
        if in_test_item {
            let Some(end) = skip_test_item(rest, &mut depth) else {
                continue;
            };
            in_test_item = false;
            rest = &rest[end..];
        }

        if let Some(ident) = find_banned_import_in_code(rest) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate import '{ident}' in {}:{}",
                path.display(),
                idx + 1
            );
        }
    }
    if state.block > 0 || state.in_str || state.raw_hashes.is_some() {
        panic!(
            "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: unbalanced comment or string state in {}",
            path.display()
        );
    }
}

fn find_banned_import_in_code(code: &str) -> Option<String> {
    let trimmed = code.trim();
    if let Some(rest) = trimmed.strip_prefix("extern crate ") {
        let ident: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !ident.is_empty() && is_banned_ident(&ident) {
            return Some(ident);
        }
    }

    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &code[start..i];
            let followed_by_colons =
                i + 1 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b':';
            if is_banned_ident(ident) {
                let before = code[..start].trim_end();
                let head = before.strip_suffix("::");
                let ends_segment = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '>';
                let absolute = head.is_some_and(|h| !h.ends_with(ends_segment));
                let relative = head.is_none() && !before.ends_with('.');
                let lead = head.unwrap_or(before).trim_end();
                let imported = lead == "use" || lead.ends_with(" use");
                if (followed_by_colons || imported) && (absolute || relative) {
                    return Some(ident.to_owned());
                }
            }
        } else {
            i += 1;
        }
    }
    None
}
