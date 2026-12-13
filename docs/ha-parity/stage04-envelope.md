<!-- stage04-envelope.md|docs/ha-parity/stage04-envelope.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Signal HA message transport

Each Signal instance subscribes to one Redis inbox. The inbox name is `NamespaceKey(namespace, "signal", "inbox", instanceID)`. The `netbird:ha:v1:` prefix and unpadded Base64 URL encoding of each component keep namespaces, nodes and key types distinct. Give each live Signal instance a distinct `instanceID` within its namespace.

The sender looks up the recipient's current owner before publishing. The owner record supplies the instance ID, per-claim session token and peer authentication state. The receiver validates the envelope and checks local stream identity and current Redis ownership before handing the message to the recipient. Redis acknowledgement reports the number of inbox subscribers for the publication. Applications recover packet loss through existing Signal and peer retry behavior.

## Authentication and bounds

The version 1 envelope covers the full encrypted Signal protobuf and both peer keys. The signed header contains the namespace, sending instance, destination instance, destination session token, destination authentication state, sending peer's ingress authentication result, Unix millisecond timestamp and a 16-byte nonce. It uses an HMAC-SHA-256 tag with the deployment's protected 32-byte signing key. Key material, tags, frame contents and lease tokens stay out of transport diagnostics. All members holding the signing key are trusted to attest to their ingress authentication checks. Redis access and signing keys must remain limited to the deployment's authorized operators and instances.

Treat each namespace as one PeerAuth trust boundary. Configure its standalone and Combined instances with equivalent Management issuer trust, credential requirements, and proof-time policy. Align the hostnames accepted for the advertised client endpoint. Local readiness can stay healthy when replica policies differ, so verify delivery through every advertised endpoint before serving traffic. Apply changes to shared issuer trust and required authentication mode in a coordinated rollout.

The receiver checks the tag before protobuf decoding. It accepts at most 4 MiB of protobuf data and an additional 512 bytes of envelope overhead. Frames expire after 15 seconds and must have timestamps at most five seconds ahead of the receiver's clock. Use synchronized clocks across the cluster. A bounded table retains up to 65,536 accepted nonces for the acceptance window and refuses a new frame when the table is full. Four workers preserve order for each recipient, with at most 64 queued frames and a shared 16 MiB frame budget. Handlers receive an operation deadline of at most two seconds and expired frames are dropped.

## Redis loss and recovery

Startup requires a successful Redis subscription acknowledgement. Once running, an idle inbox uses a PING check to detect a disconnected peer. If Redis is unavailable, the service reports the inbox as unavailable, and the worker retries with bounded backoff until it receives a new subscription acknowledgement. Remote delivery is best-effort and frames dropped during Redis loss are not replayed. Local routing for already connected peers is handled by the Signal server independently of Redis Pub/Sub. A recipient stream is still subject to its current ownership and authorization checks.

## Upgrade from the legacy HA fork

The v1 inbox and per-peer lease formats require all replicas serving one namespace to run the same generation. Reconfigure the legacy registry and signing settings as protected Stage 4 files. Set the same namespace and signing key for replicas that must route to one another, verify Redis connectivity and TLS trust, and use distinct instance IDs. Use a maintenance cutover to stop the legacy Signal replicas before admitting traffic to the v1 replicas. Check readiness and cross-instance routing after activation. Legacy Redis registration hashes and channels remain separate from the v1 keys. Rotate the cluster signing key with a coordinated replica restart so senders and receivers agree on the accepted key.
