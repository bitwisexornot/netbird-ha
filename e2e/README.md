<!-- README.md|e2e/README.md|rev 0.1.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Native end-to-end suites

Compile the NetBird binaries and tagged test binaries on the host from the same commit. Use the project's locked Go and native toolchains, ordinary Go optimization, and the shared eight-job build budget. Stage the resulting Linux amd64 executables and transfer them using the [full-system QEMU runner](../tests/integration/README.md). Launch staged test binaries in the guest from the artifact directory. The harness verifies a root-owned QEMU marker and hypervisor presence before creating processes or network interfaces.

Use the [artifact configuration example](artifacts.example.json) as `e2e-artifacts.json` at the staged artifact root. Remove fields for suites outside the selected run. Paths refer to executables beneath the staged root and are resolved inside the guest.

| Suite | Required staged binaries | Guest interfaces and tools |
| --- | --- | --- |
| MCP | Combined, `mcp.test` | `ip`, SQLite available to the host-built combined executable |
| Reverse proxy | Combined, Proxy, native NGINX, `reverseproxy.test` | `ip`, Linux bridge/veth and network namespaces |
| Remote jobs | Combined, Client, `remotejobs.test` | `ip`, `unshare`, `nsenter`, `mount`, OverlayFS and TUN |
| Agent Network | Combined, Proxy, Client, native NGINX, nblink, `agentnetwork.test` | `ip`, `curl`, `unshare`, `nsenter`, `mount`, `setpriv`, OverlayFS and TUN for the native client |

Use native NGINX from a verified package for the guest's distribution and provide its documented runtime dependencies. The harness uses it for deterministic HTTP, TLS and SSE upstream responses. Every combined server, proxy, upstream and client runs in its own namespace on the test deployment's private bridge. The combined server retains its standard and compatibility listeners within that namespace. The nblink fixture drops capabilities, hides TUN, uses a non-root UID and keeps named state only when the scenario requests it. Its namespace uses guest filesystem permissions, with a private state directory for explicit persistence checks.

Each native client daemon has a private hostname, profile directory and writable `/etc` overlay over the Debian guest tree. It manages its own resolver file while sharing the guest's base certificates and users. Client-side commands join the daemon's namespaces and use the actual NetBird resolver to look up generated Agent Network endpoints.

Example QEMU action from the staged root:

```json
{"node":"baseline","command":["sudo","-n","bin/mcp.test","-test.v","-test.timeout=25m"],"timeout_seconds":1550}
```

Staged test binaries rely only on local inputs in the default isolated lab. The optional live-provider scenarios need a separate authorized QEMU qualification setup with provider credentials and a controlled egress policy. Geolocation-dependent checks require a separately verified geolocation fixture. Product paths supporting only donor environment switches receive their explicitly selected values in the child process. Host or CI provider credentials are outside the normal guest fixture environment. Stage 02 coverage comes from the recorded guest results for each suite.
