<!-- stage04-envelope.md|docs/ha-parity/stage04-envelope.md|rev 4.0.0 -->

# Signal HA message transport

Each Signal instance subscribes to one Redis inbox. The inbox name is `NamespaceKey(namespace, "signal", "inbox", instanceID)`. The `netbranch:ha:v1:` prefix and unpadded Base64 URL encoding of each component keep namespaces, nodes and key types distinct. Give each live Signal instance a distinct `instanceID` within its namespace.

The sender looks up the recipient's current owner before publishing. The owner record supplies the instance ID, per-claim session token and peer authentication state. The receiver validates the envelope and checks local stream identity and current Redis ownership before handing the message to the recipient. The sender requires one Redis subscriber and a valid signed receipt from the recipient's owner. The owner sends a positive receipt only after a successful stream write while the lease remains valid. The receipt authenticates the exact request tag and a one-byte acceptance flag under an independent message prefix. The request already binds the namespace, node identities, session, nonce and ciphertext. Only a live request can consume a receipt. There are at most 4,096 pending receipts per process.

A positive receipt confirms a write at the remote Signal stream. Application processing and peer decryption require a separate observation. Unknown owners, refused transfers, missing receipts, full queues and ambiguous delivery return Unavailable. A deadline can expire after the remote write, so the transport never republishes an uncertain message. An application retry can still create a duplicate.

## Authentication and bounds

The version 2 envelope covers the full encrypted Signal protobuf and both peer keys. The signed header contains the namespace, sending instance, destination instance, destination session token, destination authentication state, sending peer's ingress authentication result, Unix millisecond timestamp and a 16-byte nonce. It uses an HMAC-SHA-256 tag with the deployment's protected 32-byte signing key. Key material, tags, frame contents and lease tokens stay out of transport diagnostics. All members holding the signing key are trusted to attest to their ingress authentication checks. Redis access and signing keys must remain limited to the deployment's authorized operators and instances.

Treat each namespace as one PeerAuth trust boundary. Configure its standalone and Combined instances with equivalent Management issuer trust, credential requirements, and proof-time policy. Align the hostnames accepted for the advertised client endpoint. Local readiness can stay healthy when replica policies differ, so verify delivery through every advertised endpoint before serving traffic. Apply changes to shared issuer trust and required authentication mode in a coordinated rollout.

The receiver checks the tag before protobuf decoding. It accepts at most 4 MiB of protobuf data and an additional 512 bytes of envelope overhead. Frames expire after 15 seconds and must have timestamps at most five seconds ahead of the receiver's clock. Use synchronized clocks across the cluster. A bounded table retains up to 65,536 accepted nonces for the acceptance window and refuses a new frame when the table is full. Four workers preserve order for each recipient, with at most 64 queued frames and a shared 16 MiB frame budget. Handlers receive an operation deadline of at most two seconds and expired frames are dropped.

## Redis loss and recovery

Startup requires an authenticated command PING, the exact Redis subscription acknowledgment and a second command PING after subscription. Once running, an idle inbox uses a PING check to detect a disconnected peer. If Redis is unavailable, the service reports the inbox as unavailable, and the worker retries with bounded backoff until it receives a new subscription acknowledgement. Remote delivery is best-effort and frames dropped during Redis loss are not replayed. Local routing for already connected peers is handled by the Signal server independently of Redis Pub/Sub. A recipient stream is still subject to its current ownership and authorization checks.

## Upgrade from the legacy HA fork

The v2 frame format and per-peer leases require all replicas serving one namespace to run the same generation. Reconfigure the legacy registry and signing settings as protected configuration files. Set the same namespace and signing key for replicas that must route to one another, verify Redis connectivity and TLS trust, and use distinct instance IDs. Use a maintenance cutover to stop the legacy Signal replicas before admitting traffic to the v2 replicas. Check readiness and cross-instance routing after activation. The Redis key namespace is unchanged. Mixing envelope versions within one deployment causes service loss. Rotate the cluster signing key with a coordinated replica restart so senders and receivers agree on the accepted key.
