// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Runs the zero-shadow-crypto build script against fixture packages.

use std::path::Path;
use std::process::Command;

const LOCK: &str = r#"[[package]]
name = "subject"
version = "0.0.0"
"#;

const BARE: &str = r#"[package]
name = "subject"
"#;

/// Whether the gate accepts the fixture package. A refusal must be the gate's own.
fn gate(case: &str, manifest: &str, lock: Option<&str>, lib: &str) -> bool {
    let dir = std::env::temp_dir().join(format!(
        "{}-gate-{case}-{}",
        env!("CARGO_PKG_NAME"),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    // Deep enough that the gate's five-level lockfile search never leaves `dir`.
    let workspace = dir.join("a/b/c/d");
    let pkg = workspace.join("pkg");
    std::fs::create_dir_all(pkg.join("src")).expect("fixture directories");
    std::fs::write(pkg.join("Cargo.toml"), manifest).expect("fixture manifest");
    std::fs::write(pkg.join("src/lib.rs"), lib).expect("fixture source");
    if let Some(lock) = lock {
        std::fs::write(workspace.join("Cargo.lock"), lock).expect("fixture lockfile");
    }
    let bin = dir.join("gate-bin");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let built = Command::new(rustc)
        .args(["--edition", "2021", "-o"])
        .arg(&bin)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("build.rs"))
        .status()
        .expect("rustc runs");
    assert!(built.success(), "build.rs compiles");
    let out = Command::new(&bin)
        .env("CARGO_MANIFEST_DIR", &pkg)
        .env("CARGO_PKG_NAME", "subject")
        .env_remove("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV")
        .output()
        .expect("gate runs");
    let _ = std::fs::remove_dir_all(&dir);
    let accepted = out.status.success();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        accepted || stderr.contains("ZERO-SHADOW-CRYPTO"),
        "{case}: the build script failed for another reason: {stderr}"
    );
    accepted
}

#[test]
fn a_clean_package_passes_and_a_missing_lockfile_fails_closed() {
    assert!(gate("clean", BARE, Some(LOCK), ""));
    assert!(!gate("no-lock", BARE, None, ""));
}

#[test]
fn a_dev_dependency_subtable_is_not_a_production_dependency() {
    let manifest = r#"[package]
name = "subject"
[dev-dependencies.rcgen]
version = "0.13"
"#;
    let lock = r#"[[package]]
name = "subject"
version = "0.0.0"
dependencies = [
 "rcgen",
]
"#;
    assert!(gate("dev-subtable", manifest, Some(lock), ""));
}

#[test]
fn a_rename_is_found_behind_another_mention_of_package() {
    let feature = r#"x = { version = "1", features = ["package-x"], package = "ring" }"#;
    let quoted_key = r#"x = { version = "1", "package" = "ring" }"#;
    for (case, row) in [("feature", feature), ("quoted-key", quoted_key)] {
        let manifest = format!("{BARE}[dependencies]\n{row}\n");
        assert!(!gate(case, &manifest, Some(LOCK), ""), "{row}");
    }
}

#[test]
fn a_workspace_inherited_rename_of_a_banned_crate_is_refused() {
    let manifest = format!("{BARE}[dependencies]\ntlsx = {{ workspace = true }}\n");
    let lock = r#"[[package]]
name = "subject"
version = "0.0.0"
dependencies = [
 "ring",
]

[[package]]
name = "ring"
version = "0.17.0"
"#;
    assert!(!gate("workspace-rename", &manifest, Some(lock), ""));
}

#[test]
fn char_literals_do_not_hide_production_code() {
    let quote = r#"fn f(c: char) -> bool { c == '"' || ring::digest::ok() }"#;
    assert!(!gate("quote-char", BARE, Some(LOCK), quote));
    let brace = "#[cfg(test)]\nmod t {\n    const C: char = '{';\n}\nfn p() { ring::init(); }\n";
    assert!(!gate("brace-char", BARE, Some(LOCK), brace));
}

#[test]
fn block_comments_are_not_scanned_as_code() {
    let brace = "#[cfg(test)]\nmod t {\n    /* { */\n}\nfn p() { ring::init(); }\n";
    assert!(!gate("brace-comment", BARE, Some(LOCK), brace));
    let commented = "/*\nring::init();\n*/\nfn p() {}\n";
    assert!(gate("commented", BARE, Some(LOCK), commented));
}

#[test]
fn a_cfg_test_item_does_not_hide_the_next_production_item() {
    let same_line = "#[cfg(test)] mod tests;\nuse ring::digest;\n";
    assert!(!gate("same-line", BARE, Some(LOCK), same_line));
    let field = "struct S {\n    #[cfg(test)]\n    hits: u32,\n}\nfn g() { ring::init(); }\n";
    assert!(!gate("field", BARE, Some(LOCK), field));
    let inside = "#[cfg(test)]\nmod t {\n    fn f() { ring::init(); }\n}\n";
    assert!(gate("inside", BARE, Some(LOCK), inside));
}

#[test]
fn absolute_paths_and_aliased_imports_of_banned_crates_are_refused() {
    for (case, lib) in [
        ("absolute", "fn f() { let _ = ::ring::digest::SHA256; }"),
        ("alias", "use ring as r;"),
        ("bare", "pub(crate) use ring;"),
        ("use-absolute", "use ::ring::digest;"),
    ] {
        assert!(!gate(case, BARE, Some(LOCK), lib), "{lib}");
    }
    let nested = "use crate::ring::thing;";
    assert!(gate("nested", BARE, Some(LOCK), nested));
}
