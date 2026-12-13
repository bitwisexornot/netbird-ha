<!-- native-edge-trust.md | docs/ha-parity/native-edge-trust.md | rev 0.85.1 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Native edge forwarding trust

Management uses each connection's socket address by default. Set both CIDR lists to the Traefik source address when Traefik is authorized to forward HTTP and gRPC client addresses. Use the source address the backend actually observes, which can differ from the public edge address. In Combined YAML, configure `server.reverseProxy`.

```yaml
server:
  listenAddress: "192.0.2.50:8080"
  reverseProxy:
    trustedPeers: ["192.0.2.7/32"]
    trustedHTTPProxies: ["192.0.2.7/32"]
```

For standalone Management JSON, use `ListenAddress` and `ReverseProxy` with `TrustedPeers` and `TrustedHTTPProxies`.

- `TrustedPeers` authorizes the immediate Management gRPC proxy. Combined Relay also uses it to check the source of any forwarded WebSocket address.
- `TrustedHTTPProxies` authorizes immediate HTTP proxies and identifies intermediate trusted addresses when Management resolves a gRPC forwarding chain. The native Traefik listener rebuilds forwarding metadata from each untrusted public connection.
- With empty lists, the backend uses socket addresses. CIDRs that fail parsing cause startup to fail, as do `0.0.0.0/0`, `::/0`, and IPv4-mapped IPv6 prefixes. Keep the older positional `TrustedHTTPProxiesCount` setting only if the trusted edge operates a fixed and verified hop chain. It requires an explicit `TrustedPeers` list.
- Combined `listenAddress` and standalone `ListenAddress` now bind the specified literal IP and port. Use an empty host, such as `:8080`, for an intentional wildcard bind. Give the native edge network access only to the intended backends and preserve the legacy listener on the selected interface when it is enabled.

Standalone Relay accepts `--trusted-proxies` with explicit CIDRs or addresses for an external edge. Both Relay modes accept a forwarded WebSocket address only when the socket peer is trusted and supplies one literal `X-Real-IP` and one valid `X-Real-Port`. The native Traefik route removes incoming values of both headers. Relay still requires its configured peer authentication. Legacy Relay has `--auth-secret-file` for a protected, absolute local input containing a single line. It requires service or root ownership and mode 0400 or 0600. Use one legacy authentication input or require PeerAuth.

Combined startup logs the effective modes, explicitly selected listener and proxy-list counts. Management reports OIDC discovery status and omits discovery URLs and response content. Use `/health/signal` for local Signal HTTP availability and `/health/signal-ha` when Redis-backed Signal readiness is required.

For a dedicated external Relay, direct the edge's Relay readiness check to that service's private `/ready` endpoint. Combined starts its local Relay health listener only when the process also runs Relay. Probe Combined Management through `/api/instance`.

The focused QEMU [topology](../../tests/integration/qemu/stage06-trust.example.json) uses precompiled Linux amd64 Go test binaries. In the staged tree, place `stage01.py` and `run_go_suite.py` under `guest/` and copy the [suite manifest](../../tests/integration/guest/stage06-trust.example.json) to `suite.json`. Compile each package on the host with the pinned Go toolchain and the pinned xPack compiler at `-O1`, staying within eight build jobs across the overall stage. The following output names must be under `bin/`.

| Binary | Go package |
| --- | --- |
| `combined.test` | `./combined/cmd` |
| `management.test` | `./management/cmd` |
| `management-grpc.test` | `./management/internals/server` |
| `relay.test` | `./relay/cmd` |
| `relay-ws.test` | `./relay/server/listener/ws` |
| `relay-health.test` | `./relay/healthcheck` |
| `signal.test` | `./signal/server` |
