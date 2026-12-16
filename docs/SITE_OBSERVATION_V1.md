<!-- SITE_OBSERVATION_V1.md|docs/SITE_OBSERVATION_V1.md|rev 3.0.0 -->
# Signed site observations, version 1

A NetBranch site can publish a short-lived statement about one commissioned placement. A third party vendor may use the statement to remove unavailable destinations from a private service discovery response. The statement grants no login, network route, DNS ownership, device role or application permission. The signer itself opens no listener. A separately commissioned [private pull endpoint](../infrastructure_files/native/placement.md#private-pull-endpoint) can deliver the original bytes without changing the site resolver or starting another overlay.

## Roles and installation

The existing [placement witness](../infrastructure_files/native/placement.md) measures local state. Keep its existing allocation approval and persistent generation ledger. Commission the witness first. Assign each arm a separate Ed25519 key. Deliver the public verification key and the accepted deployment, allocation, arm and validity interval to the receiving operator through an authenticated review. Keep the signing keys separate from the site approval keys.

| Path | Contents and permissions |
| --- | --- |
| `/etc/netbranch/placement/observation.json` | Optional operator profile. Use root ownership and 0640 or stricter. Omit this file to leave external publication off. |
| `/etc/netbranch/placement/observation.key` | Exactly 32 raw bytes of Ed25519 private seed. Root only, mode 0400 or 0600. Never transfer this file. |
| `/run/netbranch-placement/A.json` or `B.json` | One signed record for the local arm, published by atomic replacement. Mode 0640 under the placement service group. |
| `/run/netbranch-placement/current` | Existing local status record. This file is unsigned and cannot replace the signed record. |

Use root-owned directories with no group or world write access. Files must be regular, single-link files. The service runs the existing `watch` action. A disabled allocation, failed measurement, inconsistent scope, missing key when opted in or mismatched key closes publication. Every receiver must check expiry even if a publisher dies before removing its last file.

The profile is a JSON object with exactly these six members. All identifiers and digests in the example are synthetic. Generate a separate signing seed for each arm.

```json
{
  "version": 1,
  "arm": "A",
  "deploymentID": "99832e6e-22a5-44a3-a2f1-f58bcb611c33",
  "generation": "cf214d50-5ad1-4439-9baf-43aa7579a1bb",
  "allocationSHA256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "publicKey": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
}
```

The generation is the commissioned placement UUID. It is checked locally. The receiver binds the authorized generation by its out-of-band enrollment, allocation and key. Retire the old key before reusing an allocation across generations.

## Wire contract

The publisher emits an eight-member JSON object. There are no extensions in this version. Reject duplicate keys, unknown fields, invalid UTF-8, malformed numbers, booleans substituted for integers and documents larger than 2,048 bytes.

| Member | Rule |
| --- | --- |
| `version` | Integer 1 |
| `arm` | String `A` or `B` matching the enrolled sender |
| `deploymentID` | Canonical lowercase, hyphenated, nonzero UUID |
| `allocationSHA256` | Exactly 64 lowercase hexadecimal characters matching the accepted allocation |
| `observedMS` | Positive integer Unix milliseconds when measurement started |
| `expiresMS` | Positive integer Unix milliseconds at or before both the allocation expiry and `observedMS + 5000` |
| `healthy` | Boolean. Only true may contribute a destination. The publisher emits positive observations only. |
| `signature` | Ed25519 signature, 64 bytes rendered as 128 lowercase hexadecimal characters |

To reconstruct the signed bytes, remove only `signature`. Encode the remaining seven fields in ascending ASCII key order as compact UTF-8 JSON with no whitespace or terminal line feed. Use decimal integers and lowercase JSON booleans. Prepend the ASCII bytes of `netbranch/site-observation/v1` and one zero byte. Sign the complete bytes directly with Ed25519. The file ends with a line feed outside the signed message. The [deterministic test](../infrastructure_files/native/test_observation.py) demonstrates signature verification and rejects a signed input containing an extra line feed.

## Delivery and failure handling

1. Deliver the unchanged file bytes over a separately authenticated, operator-controlled channel. The publisher reads local state only. The receiving operator controls transport, rate limits, authorization and durable storage. Never follow a destination supplied in the message.
2. Check the exact enrolled scope, signing key and current approval before admitting the record. Require `observedMS <= nowMS < expiresMS` and a maximum lifetime of five seconds. Withdraw eligibility if the local clock is uncertain.
3. Under a per-generation, per-arm lock, compare the timestamp and hash of the complete file to the last accepted pair. Reject an older timestamp and different bytes at the same timestamp. An identical retry may repair interrupted publication. Persist the new high-water mark before publishing. Refuse state loss or conflicting enrollment.
4. Recheck expiry and active generation at use. A missing, invalid, expired, disabled or drained arm must drop out independently. If no arm qualifies, return a temporary discovery error. Never switch to a public fallback. Existing connections still require their own authorization and revocation.
5. On rollback, drain discovery first, fence both publishers, reconcile durable marks and commission a fresh generation. Leave unrelated peers, interfaces, firewall rules and resolver settings untouched.

## Scope of verification

Full-system Debian Trixie QEMU tested the publisher, an independently implemented receiver, altered-signature rejection, exact retry and fail-closed discovery. An independent Unbound resolver observed both eligible arms, either single arm and a temporary failure when both became unavailable. An unrelated live WireGuard peer remained reachable. Inputs and clocks were controlled by the lab. A production site still needs its own measured delivery latency, key custody, gateway TLS, routing and end-to-end application checks.
