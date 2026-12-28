# busbar-transport-ws

`busbar-transport-ws` is the WebSocket transport for Busbar 1.6.0. It carries duplex message frames over an HTTP/1.1 upgrade. It is not linked into the default Busbar 1.6.0 distribution. It ships as a signed drop-in `kind: transport` plugin that you place in the `plugins/` directory.

| Kind | Module / Alias | Crate | Busbar | License |
|---|---|---|---|---|
| `transport` | `ws` | `busbar-transport-ws` (logic), `busbar-transport-ws-plugin` (drop-in cdylib) | 1.6.0 | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

## Overview

The plugin is a framer. Busbar core owns the listener, the sockets and TLS, and it runs the HTTP side of a server upgrade on its own HTTP transport. Core then hands this plugin the adopted connection, or, for an upstream `ws`/`wss` dial, the signed request head to write. The plugin itself opens no sockets, dials nothing and does no TLS.

- **Sides:** server and client.
- **Methods:** `begin`, `ingest`, `emit`, `timer`, `offer`.
- **Framing:** one stream per connection (stream 1) with no multiplexing. Complete WebSocket messages become stream bodies.
- **Server handshake:** the plugin validates the upgrade head. It checks for:
  - `GET`
  - `upgrade` and `connection` headers
  - version 13
  - exactly one valid `sec-websocket-key`
  - a host

  It then answers `101` with its own `sec-websocket-accept`, computed with SHA-1 from the host. It also adds the response lines core supplies, such as `sec-websocket-protocol`. A selection must name exactly one subprotocol the client offered.
- **Refusals:** a refusal before the `101` is the HTTP transport's status response. After the `101`, core's refusal becomes a close frame: a 4xx refusal becomes close code `1008`, and a 5xx refusal becomes `1011`.
- **Client dial:** the plugin always writes `GET`, drops hop-by-hop and framing headers (`te`, `trailer`, `keep-alive`, `content-length`, `proxy-connection`, `transfer-encoding`), and adds four handshake lines to the head core signed:
  - `upgrade`
  - `connection`
  - `sec-websocket-version`
  - a fresh `sec-websocket-key` from the host

  It then checks the answer's accept value. If the answer selects a subprotocol, it must be one the head offered. Sealed subprotocol offers are refused because the plugin cannot check the selection. The dial offers ALPN `http/1.1`. The accepted side advertises no ALPN.
- **Extensions:** the plugin negotiates no WebSocket extensions, including `permessage-deflate`. A dial whose head requests an extension is refused, and so is a `101` that selects one.
- **Message ceiling:** the configured limit applies to complete incoming and outgoing application messages, including all fragments. Each data frame is also limited to 1 GiB. The sender splits larger messages into continuation frames. Control frames have an independent 125-byte payload limit, even when the message ceiling is smaller.
- **Randomness and digests:** the handshake key, the SHA-1 digest and the frame masks all come from the host. No crate in this plugin supplies them.
- **Errors:** `7160` means the settings were refused: an unknown key, or a ceiling that is not an unsigned integer of at least 1. It comes back as a configuration refusal. See [`docs/diagnostics.json`](docs/diagnostics.json).
- **Safety:** the plugin's code contains no `unsafe`. The only `unsafe` token in the image is inside the SDK's `export!` macro in the cdylib crate.

## Configuration (Busbar 1.6.0)

Drop the signed `busbar-transport-ws` tarball into the plugins directory and enable plugin loading. At boot the transport is sealed in alongside the linked transports.

```yaml
plugins:
  enabled: true
  dir: plugins

limits:
  request_body_max_bytes: 33554432   # 32 MiB, the default
```

The plugin has one setting, the message ceiling. Core takes the top-level `limits.request_body_max_bytes` and passes it to the plugin's JSON settings document under the literal key `limits.request_body_max_bytes`.

| Setting (plugin settings key) | Type | Default | Description |
|---|---|---|---|
| `limits.request_body_max_bytes` | unsigned integer, ≥ 1 | `33554432` (32 MiB) | Optional. Maximum application message size in either direction. Data frames are capped at 1 GiB. Control frames have a separate 125-byte limit. |

The settings document is a JSON object with at most this one optional key. An empty document or `{}` uses the default. The plugin refuses the following with error `7160`:

- `null`
- arrays and other non-object shapes
- unknown keys
- a repeated key
- a value of `0`

`check` (dry run) and `open` use the same parse, so a dry run accepts exactly what `open` accepts.

A reconfigure opens a new instance. The new ceiling applies only to connections begun after the reconfigure, and existing connections keep the ceiling they began with.

## Upgrading from 1.5.5

- The default message ceiling is 32 MiB, the same as the 1.5.5 transport body limit. A deployment that never set the limit sees the same bound.
- In 1.6.0 the WebSocket transport is not part of the default distribution. Install the signed `busbar-transport-ws` tarball into the plugins directory and set `plugins.enabled: true`, as shown in [Configuration](#configuration-busbar-160).
- The plugin's identity is `busbar-transport-ws`. Its former name, `ws`, remains its module alias.

## Conformance

The Autobahn conformance suite (`testing/conformance/ws.sh`, harness in `testing/ws-conformance`) runs Autobahn|Testsuite natively from a staged offline bundle. The suite does not include the Busbar kernel: it loads the plugin into the SDK's native host target. Its results therefore say nothing about how the assembled Busbar product's listener behaves.

- **Controls:** an independent control and a negative control grade Autobahn's own testee server. The testee runs once bare and once behind a corrupting relay.
- **Plugin runs:** the full case set then runs against the plugin's signed release cdylib, and again against a mutant of it. The mutant must record actual corruption, and the judge must catch it.
- **Shutdown:** every target must finish with its connection threads joined. Missing inputs or a failed shutdown fail the suite.
- **Native target:** `testing/ws-conformance/bin/native-target.sh` invokes `busbar-plugin-conformance ws-target` on `BUSBAR_PLUGIN_CDYLIB`, which is required.
- **Environment:**
  - The runner also requires `BUSBAR_CONFORMANCE_SELF_PACK` and the public trust root `BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY`.
  - `BUSBAR_WS_NATIVE_TARGET` defaults to `native-target.sh`.
  - When `BUSBAR_PLUGIN_CDYLIB_SHA256` is unset, it is computed with `sha256sum` from `BUSBAR_PLUGIN_CDYLIB`.
- **No builds:** the suite never builds code.
- **Reports:** each report keeps:
  - source pins
  - instrument identity
  - exact fixture, package and library hashes
  - every exit status
  - evidence that shutdown joined all threads

The offline tooling is described in [`testing/conformance/OFFLINE-TOOLS.md`](testing/conformance/OFFLINE-TOOLS.md).

## Building & Testing

Build the drop-in cdylib:

```bash
cargo build --release -p busbar-transport-ws-plugin --features dropped-in
```

The `dropped-in` feature exports the `busbar_plugin` symbol that the drop-in artifact needs. It is off by default, so a Busbar build that links the `busbar-transport-ws` rlib as a compiled-in row carries no duplicate symbol.

Run the logic crate's tests:

```bash
cargo test -p busbar-transport-ws --locked
```

The full workspace suite also runs `transport-ws-plugin/tests/load_into_core.rs`:

```bash
cargo test --workspace --locked
```

That test requires `BUSBAR_BIN`, `BUSBAR_PLUGIN_PACK_BIN` and `BUSBAR_PLUGIN_CDYLIB_SHA256`. It also needs a built cdylib, located through `BUSBAR_PLUGIN_CDYLIB` or in the Cargo profile directory.

Test builds turn on the test-only features `test-seeded` and `golden`; shipped builds never include them:

- `test-seeded` fixes the handshake key and uses an all-zero mask for frames sent from a dialled connection. It never changes the bytes of an accepted connection.
- `golden` turns on the SDK host side for the wire-golden recorder.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
