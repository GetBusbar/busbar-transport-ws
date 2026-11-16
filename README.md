<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-transport-ws

First-party signed kind:transport plugin cdylib: the ws transport, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `transport` | `ws` | `busbar-transport-ws-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-transport-ws` is a `kind: transport` busbar plugin.

## Config

Configured under the `ws` module name.

The settings object accepts `limits.request_body_max_bytes`, a positive integer byte count. It
bounds both a complete incoming message and an individual frame, and bounds outgoing messages.
An omitted value uses the default (32 MiB). A reconfigure opens a new instance, so the ceiling applies to
conns begun after it; existing conns keep the ceiling they began with.

The plugin negotiates no WebSocket extensions, including permessage-deflate. A dial whose head requests an
extension, or a 101 that selects one, is refused. Core runs the HTTP side of a server upgrade (IF §12.27) and
hands this transport the adopted conn with the request head (`begin`, CONN_UPGRADED): the transport validates
the handshake headers (GET, `upgrade`, `connection`, version 13, one valid `sec-websocket-key`, a host),
answers the 101 with its own `sec-websocket-accept` (SHA-1 from the host) plus the lines the plane answered
(for example `sec-websocket-protocol`), and serves stream 1. A refusal before the 101 is the HTTP transport's
status response; after it, core's `emit(E_REFUSE)` is a close frame (4xx 1008, 5xx 1011). On a dial the
transport adds exactly the four handshake lines (`upgrade`, `connection`, `sec-websocket-version`, a fresh
`sec-websocket-key` from the host) to the head core signed, checks the answer's accept, and requires a
selected subprotocol to be one the head offered. The host connector supplies sockets and TLS for `wss`; this
plugin frames the bytes.

The Autobahn harness (`testing/ws-conformance`) grades a std-only control peer. Its subject leg needs a
MIN-3 stream target in `busbar-plugin-test`, which the SDK does not ship yet (the old one drove the removed
facade door); until it does the subject and negative-control legs have no subject.

## Build

```bash
cargo build --release -p busbar-transport-ws-plugin
```

## Tests

```bash
cargo test --workspace --locked
```

## License

Apache-2.0. See [LICENSE](LICENSE).
