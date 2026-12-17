<!-- README.md|e2e/README.md|rev 4.2.0 -->
# Native end-to-end suites

Compile the NetBranch binaries and tagged test binaries on the host from the same commit. Use the declared Go version, a distribution compiler, ordinary Go optimization, and the shared eight-job build budget. Put the resulting Linux amd64 executables in the artifact directory and transfer them using the [full-system QEMU runner](../tests/integration/README.md). Launch the tests inside the guest from that directory. The harness verifies a root-owned QEMU marker and hypervisor presence before creating processes or network interfaces.

Use the [artifact configuration example](artifacts.example.json) as `e2e-artifacts.json` at the artifact directory root. Remove fields for suites outside the selected run. Paths refer to executables beneath that directory and are resolved inside the guest.

| Suite | Required binaries | Guest interfaces and tools |
| --- | --- | --- |
| Reverse proxy | Combined, Proxy, native NGINX, `reverseproxy.test` | `ip`, Linux bridge/veth and network namespaces |
| Remote jobs | Combined, Client, `remotejobs.test` | `ip`, `unshare`, `nsenter`, `mount`, OverlayFS and TUN |
| Agent Network | Combined, Proxy, Client, native NGINX, nblink, `agentnetwork.test` | `ip`, `curl`, `unshare`, `nsenter`, `mount`, `setpriv`, OverlayFS and TUN for the native client |

## Identity fixture and limits

Inside the disposable Debian guest, prepare a root-owned directory at `/run/netbranch-e2e` with mode 0700. Create two regular files with mode 0600. Use combined.yaml for a complete combined configuration with the enrolled public trust profile, a dedicated PostgreSQL database and a TLS listener on port 8080. The server certificate must cover `netbranch.local` and chain to the guest trust store. The harness substitutes @DATA_DIR@, @EXPOSED_URL@ and @DISABLE_GEOLITE_UPDATE@ in this fixture. Put the disposable, short-lived Dashboard bearer of an already mapped test administrator in dashboard.jwt. Issue it just before the run and destroy the fixture after teardown. Never distribute this directory with test artifacts.

The harness verifies the TLS endpoint and current principal before exercising the REST client. Tests requiring legacy setup-key enrollment, local owner creation, SQLite snapshots, public proxy sign-in or previous peer flows require a separate migration. Exclude these cases from release qualification and record each as unverified until its replacement passes.

Use native NGINX from a verified package for the guest's distribution and provide its documented runtime dependencies. The harness uses it for deterministic HTTP, TLS and SSE upstream responses. Every combined server, proxy, upstream and client runs in its own namespace on the test deployment's private bridge. The combined server retains its standard and compatibility listeners within that namespace. The nblink fixture drops capabilities, hides TUN, uses a non-root UID and keeps named state only when the scenario requests it. Its namespace uses guest filesystem permissions, with a private state directory for explicit persistence checks.

Each native client daemon has a private hostname, profile directory and writable `/etc` overlay over the Debian guest tree. It manages its own resolver file while sharing the guest's base certificates and users. Client-side commands join the daemon's namespaces and use the actual NetBranch resolver to look up generated Agent Network endpoints.

Run the following example action from the guest artifact directory.

```json
{"node":"baseline","command":["sudo","-n","bin/reverseproxy.test","-test.v","-test.timeout=25m"],"timeout_seconds":1550}
```

Test actions use local inputs in the default isolated lab. The optional live-provider scenarios need a separate authorized QEMU qualification setup with provider credentials and a controlled egress policy. Geolocation-dependent checks require a separately verified geolocation fixture. Product paths supporting only donor environment switches receive their explicitly selected values in the child process. Host or CI provider credentials are outside the normal guest fixture environment. Record guest results for each suite.
