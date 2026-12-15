<!-- README.md|proxy/README.md|rev 1.0.0-ha.1 -->

# Reverse proxy in the user-only deployment

The proxy is an optional service with a separate Management connection. This revision retires the former browser identity flow. Management refuses interactive service configurations and returns an unimplemented status for the former login and session RPCs. The Dashboard excludes publishing controls. Keep applications that previously required interactive sign-in offline until an approved replacement exists. Clearing their authentication settings can expose them to unauthenticated requests.

## Private HTTP requests

1. Give the backend a dedicated private destination. Keep its own login and authorization enabled. Limit routing and DNS to approved groups. Keep the public edge closed and prevent direct access from other networks.
2. Provision a separate proxy machine identity through the site's controlled procedure. Bind the proxy to its permitted account and backend. Never send Dashboard or native user credentials to the proxy. A proxy access token identifies a service and cannot enroll a user.
3. Select an enabled private HTTP service with at least one allowed group. Require a request on its account's overlay listener, a matching source in the local peer roster and a live Management decision. A private-looking address on a public listener is insufficient.
4. Management checks account scope, service state, peer ownership, access groups and the current PostgreSQL lease. The proxy waits up to five seconds for each request. It stores no positive decision and issues no tunnel session cookie. An unavailable authority, expired lease or withdrawn permission denies the next request. An open stream requires a separate lifetime and reauthorization policy.
5. Test the deployed listener, backend certificate, routing, revocation, policy changes, replica failure and absence of direct exposure before admitting real users. See the [qualification record](../docs/QUALIFICATION-261215.md). The guest tests cover the request and RPC handlers independently. A deployed proxy, service enrollment and working end-to-end transport still need site qualification.

## Public mappings and target rules

Public services have separate policy. A service without authentication is public. Non-interactive service credentials, header checks, PIN and local password mechanisms cannot establish a vendor user identity. Do not reuse them as an interactive sign-in replacement.

The longest literal, case-sensitive location prefix selects both the upstream and its access rule. For example, `/api` also matches `/apiv2`. Use `/api/` when the trailing slash matters. Deleting a target can expose a less specific rule. Review the complete set after every change.

| Target action | Effect |
| --- | --- |
| `inherit` | Apply the service policy. |
| `block` | Reject the request without falling through to another target. |
| `bypass` | Skip user authentication on explicitly public targets only. Private and Agent Network targets cannot use it. Network restrictions still apply. |

Keep backend TLS verification enabled with the enrolled DNS name and trust root. Strip client-supplied identity headers and session credentials before forwarding. Validate path encoding, ambiguous authorities, header policy and custom upstream headers at every hop. Preserve upstream notices and deploy matching proxy and Management versions together.
