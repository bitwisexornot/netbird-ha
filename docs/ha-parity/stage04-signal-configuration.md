<!-- stage04-signal-configuration.md | docs/ha-parity/stage04-signal-configuration.md | rev 4.0.0 -->

# Configure Signal HA

Select one protected Signal HA YAML file for each Signal process. The standalone
Signal binary accepts its path through `run --signal-ha-config`. Combined
NetBranch accepts the path in `server.signalHAConfigFile`. Both use the same
strict file format. Omit the selection for ordinary single-instance Signal
operation. Retire the legacy `--ha-enabled`, `NB_HA_ENABLED`, and old HA
configuration sections when migrating.

For example, place this configuration at `/etc/netbranch/private/signal-ha.yaml`
with mode `0400` or `0600`. Give ownership to the account running the service
and allow that account to traverse its parent directories.

```yaml
redisAddress: "redis.ha.example:6380"
redisUsername: "signal-ha"
redisPasswordFile: "/etc/netbranch/private/redis-password"
tls: true
tlsCAFile: "/etc/netbranch/redis-ca.pem"
tlsServerName: "redis.ha.example"
namespace: "production-network"
instanceID: "signal-west-a"
leaseTTL: 15s
timeout: 2s
signingKeyFile: "/etc/netbranch/private/signal-envelope-key"
```

- Each Redis address is one host and TCP port. Use brackets for IPv6 literals.
  Signal uses Redis database zero. A configured ACL username needs a password
  file. Its contents are one nonempty line.
- Redis TLS checks the certificate against the connection host or the provided
  `tlsServerName` and uses TLS 1.2 or later. Use `tlsCAFile` for a private CA
  bundle. Omit it to use system roots. For Redis mutual TLS, set both
  `tlsCertFile` and `tlsKeyFile`. The password, client private key, and envelope
  signing key files follow the same private-file requirements as the YAML.
  CA and client certificate files must be regular files owned by the service
  account or root, without group or other write permissions. All referenced
  paths are absolute and final symlinks are refused.
- Replicas that exchange Signal traffic share a namespace and the same 32-byte
  envelope signing key. The protected key file contains exactly 64 hexadecimal
  characters with an optional trailing newline. Use distinct `instanceID`
  values for simultaneously active replicas. Omitting the ID generates a new
  one at each startup.
- The default lease TTL is 15 seconds and the default Redis operation timeout
  is 2 seconds. The TTL can be 3 seconds through 5 minutes. The timeout can
  be 50 milliseconds through 10 seconds and must be at most a third of the TTL.

## Select peer authentication

Signal HA requires trusted Management Ed25519 verification keys. Provide the
base64 public keys through the existing standalone flags. The key in
`--peer-auth-public-keys` must correspond to the Management instance issuing
the peers' tokens. Every HA replica must enable
`--peer-auth-required` on every standalone replica.

```sh
netbranch-signal run --port 8443 --listen-host-file /etc/netbranch/private/signal.bind \
  --signal-ha-config /etc/netbranch/private/signal-ha.yaml \
  --peer-auth-public-keys '<Management public key>' --peer-auth-required \
  --cert-file /etc/netbranch/signal-cert.pem --cert-key /etc/netbranch/private/signal-key.pem
```

Use a protected [Signal bind file](../../signal/README.md#run-signal-as-a-native-service)
for each host. Without it only loopback accepts connections. Verify the TLS
name and peer proof hostname independently of the numeric bind IP.

The configured Signal port serves HTTP/2, gRPC and the WebSocket proxy.
No secondary TCP listener is opened for older clients. Advertise the actual
TLS endpoint and allow that port through the service firewall.

For Combined, add these settings to the existing `server` configuration. The
`signingKeyFile` is Management's protected Ed25519 PKCS#8 PEM file. Combined
derives its local Signal verification key from it. Give Combined replicas
whose peers need to connect interchangeably the same Management signer.

```yaml
server:
  signalHAConfigFile: "/etc/netbranch/private/signal-ha.yaml"
  peerAuth:
    signingKeyFile: "/etc/netbranch/private/management-signing.pem"
    required: true
```

The Combined file selects the local Signal service and conflicts with an
external `server.signalUri`. With local Relay and `server.peerAuth.required:
true`, omit the legacy `server.authSecret` as required by Combined's existing
Relay configuration.

HA startup rejects missing verification keys and optional peer credentials.
Provision one Management signing key on every Combined replica before
starting any of them. Use an absolute path to a regular file owned by the
service user or root with mode 0400 or 0600. A missing, symlinked, malformed
or readable-by-others signer prevents startup. HA never generates a
replica-local substitute. Keep it distinct from the Signal envelope key.

Verify every client has a usable Ed25519 profile key and receives a
Management token bound to both its peer and signing keys. Issue a fresh
profile through the approved identity flow when either key is unusable.
Check signed registration and delivery through each replica, and require
missing or invalid proofs to be refused. Use consistent hostname restrictions,
proof time policy and issuer trust across the namespace. Drain replicas for
a coordinated signer change, then reconnect and verify clients. Do not
relax proof enforcement as a recovery action.

## Combined endpoint selection

Set `server.listenAddress` and `server.healthcheckAddress` to explicit unicast IP addresses with ports. Local STUN binds the service IP and the listed UDP ports. In a Management HA deployment use `server.store.engine: postgres` and configure `server.store.encryptionKey`. Omit `store.dsn`, `store.file`, `activityStore`, `accessLogStore` and `cacheRedisURLFile`. The protected Management HA file selects these endpoints. Compare the logged `endpoint_sha256` digest on replicas with the same storage topology. The digest covers the configured Redis target, database and TLS mode, and the ordered PostgreSQL host, port and database targets. Credential rotation alone leaves it unchanged.

## Check readiness and recover

`GET /health/signal-ha` on the primary Signal port, or on Combined's normal
HTTP port, returns 204 when its Redis connection and inbox are ready and 503
during HA degradation. An instance without Signal HA enabled returns 404.
The existing Signal RPC health path reports local liveness. During Redis loss,
existing streams can continue local delivery until their last confirmed lease
deadline. An expired stream closes even if Redis is still unavailable. New
registrations and cross-node traffic can return a retryable unavailable result
until Redis ownership and the inbox recover. Disconnected peers then reconnect
through their normal client flow.

Send SIGTERM for orderly shutdown. Signal stops participating in routing and
releases the peer claims it still owns. If the process is killed or loses
Redis before release, its unrenewed peer leases age out independently. Surviving replicas
continue renewing their own claims. A late disconnect or release from the former
owner cannot remove a new owner's claim.

For a migration or rollback, stop the affected replicas before changing the
active key or envelope generation. Preserve the previous deployment files and
signing material and move the group to one compatible release. Use the same
namespace and signing key on the restarted peers and check cross-node routing
before adding them back to traffic. To rotate the envelope key, replace it in
the protected files and restart the group with the new key in a coordinated
maintenance window. Old owner records remain bounded by their lease TTL.

For details, see [Signal envelopes and Redis upgrade semantics](stage04-envelope.md),
[shared lease fencing](stage04-locks.md), and the [Stage 04 QEMU fixtures](../../tests/integration/guest/STAGE04.md).
