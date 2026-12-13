<!-- TURN.md|infrastructure_files/native/TURN.md|rev 0.85.1 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Native TURN

Use the pinned coturn executable from the verified amd64 binary archive. Stage its matching Debian runtime libraries locally and use the native installer to publish `current/bin/turnserver`. Set `services.coturn` in the [native installer service profile](INSTALLER.md) to the absolute path of a root-owned private coturn configuration. The preparer installs `netbird-ha-coturn.service` under the dedicated `nbha-coturn` account and restricts the installed configuration to root and that service group. Declare the actual TCP and UDP client listeners in the installer runtime profile. A TCP readiness probe confirms the listener is accepting connections. Verify STUN Binding and authenticated TURN allocation separately.

## coturn configuration

Use separate TURN and NetBird Relay secrets. The following profile uses coturn's timestamped long-term REST credentials. Install it with mode `0600`, substitute the site's listening and relay addresses, and put the deployment's private shared value on the `static-auth-secret` line. Keep the configured relay port range open to the peer networks that use this service. If the host is behind NAT, configure a checked `external-ip=public/private` mapping and preserve the allocated ports through translation.

```ini
listening-ip=192.0.2.10
relay-ip=192.0.2.10
listening-port=3478
min-port=49152
max-port=49251
realm=turn.example.com
use-auth-secret
static-auth-secret=REPLACE_WITH_RANDOM_TURN_SECRET
fingerprint
no-cli
no-multicast-peers
no-software-attribute
no-tls
no-dtls
no-tcp-relay
log-file=stdout
simple-log
pidfile=/opt/netbird-ha/service-state/coturn/turnserver.pid
userdb=/opt/netbird-ha/service-state/coturn/turn.sqlite
```

The sample enables UDP relay and unauthenticated STUN Binding. It serves plain TURN on the private test network. For exposed TURN services, install site certificates and a service-readable private key, configure the secure listener and `turns:` URI, and qualify that listener separately. Keep coturn's peer restrictions aligned to the network policy and reachable endpoints. Coturn serves the UDP transport directly on its own listeners. The HTTPS reverse proxy handles Management and NetBird Relay.

## Management configuration

Create an independent mode `0600` TURN secret file with a randomly generated value, such as a 32-byte hexadecimal string. Make it and the following TURN settings readable by each Management service identity. The default native service runs as `nbha-server`. The settings and secret are separate from the public dashboard configuration and from the Relay signing material.

```yaml
secretFile: /etc/netbird-ha/turn.secret
credentialsTTL: 12h
uris:
  - turn:turn.example.com:3478?transport=udp
```

Set Combined `server.turnConfigFile` or standalone JSON `TURNConfigFile` to that settings file. The file requires private mode `0400` or `0600`, an absolute path, and the configured Management user or root as owner. The secret requires at least 32 base64, URL-safe or hexadecimal characters. Configure one or more `turn:` or `turns:` URIs and an explicit credential lifetime of at least two seconds. Use the same lifetime and secret on every Management replica configured for the same coturn backend. Standalone deployments that already use inline `TURNConfig` can continue to use it. The protected file and inline settings are mutually exclusive.

With Combined, configure `server.stuns` to advertise coturn as external STUN and disable the embedded STUN listener. For example, use `uri: stun:turn.example.com:3478` and `proto: udp`. Without this override, existing Combined STUN settings and the conventional native listener retain their current behavior. NetBird Relay remains separately configured via its own endpoints, PeerAuth signing keys and token policy.

Management sends short-lived TURN credentials through the authenticated Sync stream and refreshes them before expiry. A service deployment must keep clocks synchronized. Coturn accepts overlapping `static-auth-secret` entries. To rotate, provision the new secret on coturn alongside the old one and apply it with a rolling service restart. Then change Management's protected input to the new secret and restart each Management replica. Keep the previous secret available on coturn for at least the old credential lifetime measured from the last old issuance. Remove it after expiry and verify a new allocation. Restarting a single coturn instance interrupts allocations served by that instance. Schedule instance-local changes or drain redundant servers into maintenance as appropriate.

## QEMU qualification

The [Stage 06 TURN topology](../../tests/integration/qemu/stage06-turn.example.json) runs the checked-in fixture inside the pinned Debian 13 guest. It installs coturn from the archive through the native service preparer, verifies its service identity and protected file, and runs coturn under systemd. The guest gives the server, client and data recipient distinct private test addresses. In both Combined and standalone Management modes, it performs unauthenticated STUN Binding, obtains a real setup key through REST, reads TURN credentials from encrypted gRPC, and proves UDP payload movement both ways through the allocation. It checks wrong and expired credentials with explicit authorization refusals, confirms a replacement credential arrives on the established stream before expiry, and verifies both deployed secrets during planned overlap. The fixture checks the journal for the generated TURN and Relay secret values.

Stage the guest files `stage01.py`, `stage03_transport.py`, `version_probe.py` and `stage06_turn.py` below `guest/`. Stage `services.py`, `activation.py` and `systemd/` from the native installer below `native/`. Stage Combined and standalone Management as `bin/netbird-server` and `bin/netbird-management`, and the archive's coturn executable as `bin/turnserver`. Copy the existing locked `geo/` fixtures and the pinned libevent, libmicrohttpd and SQLite Debian packages listed in the fixture to `packages/`. Build the fixture and configuration test on the host and stage both executables.

```sh
CGO_ENABLED=1 CGO_CFLAGS=-O1 go test -c -mod=readonly -p 8 -tags stage06_turn \
  -o "$ARTIFACTS/bin/stage06-turn.test" ./tests/integration/guest/turnprobe
CGO_ENABLED=1 CGO_CFLAGS=-O1 go test -c -mod=readonly -p 8 \
  -o "$ARTIFACTS/bin/stage06-turn-config.test" ./management/internals/server/config
python3 tests/integration/qemu/run.py \
  --image "$QEMU_IMAGE" --image-sha256 003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0 \
  --topology tests/integration/qemu/stage06-turn.example.json \
  --artifacts "$ARTIFACTS" --output "$EVIDENCE"
```

The TURN fixture qualifies UDP allocation and credential rotation in the stated coturn profile. The NetBird peer fixtures cover direct WireGuard and forced native Relay. TLS, DTLS, TCP data relay and an external NAT mapping need their own deployment fixtures if enabled.
