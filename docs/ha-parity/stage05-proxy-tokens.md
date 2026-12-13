<!-- stage05-proxy-tokens.md | rev 0.85.1 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Stage 05 proxy access token compatibility

Existing proxy credentials created by the earlier HA fork keep their original `nbx_` token and stored SHA-256 digest. Management recognizes the previous checksum and the current NetBird checksum. The checksum identifies a format. Authentication compares the digest of the entire submitted token to a stored record, including its original checksum bytes. Changing a checksum produces a different credential. Successful authentication still requires an unexpired, unrevoked record and its original account scope.

## Cutover and rollback

1. Preserve existing proxy secrets and the Management database during rollout. Existing proxy instances continue using the same credentials. Management authenticates them against the stored digests.
2. Upgrade every Management replica that a proxy can reach before issuing replacement credentials. New tokens use NetBird 0.85.1's canonical format. Earlier fork servers accept their legacy format and cannot authenticate canonical tokens.
3. To rotate a credential, issue a replacement using the account REST endpoint for tenant-scoped proxies or the operator CLI for Management-wide proxies. Store the new secret, switch one proxy at a time, and verify its connection and mapping stream. Revoke the prior token once the proxy uses the replacement.
4. A rollback to the older fork requires credentials issued in its original format. Keep an approved, unrevoked fallback available during rollout if rollback may be required. Preserve the original checksums, stored digests and revocation records.

New RPCs reject expired and revoked tokens at lookup. A mapping stream inherits the token expiration deadline. Management rechecks stored validity before transmitting each mapping batch or update and every minute while the stream is open. The stream closes on revocation or if Management cannot verify the token during a check. A proxy can reconnect with a valid credential when Management and the token store are healthy.

Use an explicit positive duration for credentials that must expire. An empty CLI duration or an omitted or zero REST duration intentionally creates an unbounded credential. CLI day totals above 106751 and REST second totals above 9223372036 exceed the supported duration representation and are rejected.
