// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CI-built process fixture for the native host target. Kernel not present.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn run() -> Result<(), String> {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use busbar_plugin_test::native_stream::{
        public_key_from_hex, FirstPartyKey, MessageStreamSubject, StreamLimits, TrustConfig,
        TrustInput,
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 5 || !matches!(args[0].as_str(), "linked" | "signed-drop-in") {
        return Err("usage: native_ws_target IMAGE READY STOP REPORT normal|mutant".into());
    }
    let mutant = match args[4].as_str() {
        "normal" => false,
        "mutant" => true,
        _ => return Err("mode must be normal or mutant".into()),
    };
    let ready = PathBuf::from(&args[1]);
    let stop = PathBuf::from(&args[2]);
    let report_path = PathBuf::from(&args[3]);
    if ready.exists() || stop.exists() || report_path.exists() {
        return Err("fixture paths must be fresh".into());
    }
    let run_timeout = Duration::from_secs(7200);
    let limits = StreamLimits {
        header_bytes: 64 * 1024,
        header_fields: 128,
        stream_count: 64,
        messages: 1024,
        message_bytes: 64 * 1024 * 1024,
        assembly_bytes: 64 * 1024 * 1024,
        queued_bytes: 64 * 1024 * 1024,
        output_records: 1024,
        output_bytes: 64 * 1024 * 1024,
        wire_records: 1024,
        wire_bytes: 64 * 1024 * 1024,
        connections: 16,
        io_timeout: Duration::from_secs(30),
        run_timeout,
    };
    let target = MessageStreamSubject::http_upgrade(
        &busbar_transport_ws::PLUGIN,
        br#"{"limits.request_body_max_bytes":67108864}"#,
        limits,
    )
    .map_err(|e| format!("subject: {e:?}"))?;
    let target = if mutant { target.mutant() } else { target };
    let served = if args[0] == "linked" {
        target.serve_linked()
    } else {
        let required = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("missing {name}"))
        };
        let archive = PathBuf::from(required("BUSBAR_CONFORMANCE_SELF_PACK")?);
        let digest = required("BUSBAR_PLUGIN_CDYLIB_SHA256")?;
        let public_key = public_key_from_hex(&required("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY")?)
            .map_err(|_| "invalid harness public key")?;
        let empty = BTreeMap::new();
        let mut trust = TrustConfig::from_config(TrustInput {
            publishers: &[],
            allow_untrusted: false,
            min_versions: &empty,
            first_party_floors: &empty,
            binary_version: env!("CARGO_PKG_VERSION"),
        })
        .map_err(|_| "invalid trust configuration")?;
        // Same explicit job public root as the production test-harness boot policy. No secret is read.
        trust.first_party_key = Some(public_key);
        trust.first_party_keys = vec![FirstPartyKey::unnamed(public_key)];
        let archive = std::fs::read(&archive).map_err(|e| format!("read package: {e}"))?;
        target.serve_signed_package(&archive, &digest, &trust)
    }
    .map_err(|e| format!("admission/start: {e:?}"))?;

    let pending = ready.with_extension("pending");
    std::fs::write(&pending, format!("{}\n", served.addr())).map_err(|e| e.to_string())?;
    std::fs::rename(&pending, &ready).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + run_timeout;
    while !stop.exists() && served.report().first_failure.is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let result = served.finish();
    let (report, clean) = match result {
        Ok(report) => (report, true),
        Err(report) => (*report, false),
    };
    let value = sonic_rs::json!({
        "subject": report.subject,
        "image": report.image,
        "canonical_name": report.canonical_name,
        "library_sha256": report.library_sha256,
        "package_sha256": report.package_sha256,
        "connections": report.connections,
        "mutations": report.mutations,
        "first_failure": report.first_failure.map(|e| format!("{e:?}")),
        "joined": true,
        "clean": clean,
    });
    let bytes = sonic_rs::to_vec_pretty(&value).map_err(|e| e.to_string())?;
    std::fs::write(report_path, bytes).map_err(|e| e.to_string())?;
    if clean {
        Ok(())
    } else {
        Err("native target failed; see report".into())
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    let result = run();
    #[cfg(not(target_os = "linux"))]
    let result: Result<(), String> = Err("signed native subject requires Linux".into());
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("{reason}");
            std::process::ExitCode::FAILURE
        }
    }
}
