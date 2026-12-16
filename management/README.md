<!-- README.md | management | rev 4.1.0 -->

# NetBranch Management

Management synchronizes peer configuration and access policy. This fork requires an external identity authority. Legacy identity configuration, local user bootstrap, interactive proxy sign-in and new personal access token or setup key issuance are unavailable.

## Deployment

For a site installation, follow the [native installer guide](../infrastructure_files/native/INSTALLER.md). The [Combined service](../combined/cmd/config.go) uses YAML and reads its verification profile from `server.identity`. Standalone Management uses JSON and reads the profile from `Identity`.

To prepare a standalone node, start from [management.example.json](../infrastructure_files/native/management.example.json). Replace every placeholder. Both replicas need the same reviewed public endpoints, peer-token Ed25519 signing key and data encryption key. Authorize only the intended Management signer on Signal and Relay. Keep the external identity signing key off both nodes.

Run [fresh commissioning](tools/commission/README.md) once per site and configure [isolated stream readers](tools/issuer-sync/README.md) before sending any user traffic. The [host access guide](../docs/Host_Access.md) covers the additional issuer and destination policies for SSH and VNC. An account owner alone does not receive host access.

- Store the completed configuration in `/etc/netbranch/secrets/management.json`. Restrict the directory to approved service principals. Use mode `0400` or `0600` for the configuration and its secrets, owned by the account that reads them.
- Set the issuer, tenant, dashboard and client origins and HTTPS verification key URL to their exact agreed values. Install the corresponding CA bundle at `/etc/netbranch/trust/issuer.pem` with administrator-controlled write access. Keep the authority’s private signing keys off the Management nodes.
- Set `DeploymentFile` to `/etc/netbranch/deployment.json` and use the same approved bytes on both replicas. Keep this policy root-owned and read-only to the service. Its public profile digest must match the service profile. Install the protected peer signer under `/etc/netbranch/secrets/management-signing.pem` as specified in `PeerAuth.SigningKeyFile`.
- Set `ManagementHAConfigFile` to `/etc/netbranch/secrets/management-ha.yaml`. Use the [HA example](../infrastructure_files/native/management-ha.example.yaml) to reference private Management and event PostgreSQL connection files and the Redis URL file. Verify database TLS and hostname validation before starting a node.
- The example binds to loopback. Terminate external TLS at the trusted edge and forward HTTP and gRPC to that listener. Expose only the required routes.

Run as the designated service account with a writable data directory. Use `netbranch-management management --help` to inspect the flags for your build. Listener flags may override file settings.

```sh
netbranch-management management --config /etc/netbranch/secrets/management.json --log-file console
```

An empty HTTP 204 from `GET /api/health/management` confirms the handler is reachable. Check database, key refresh and authenticated authorization separately.

## Protocol development

Use the [shared protobuf generator](../shared/management/proto/generate.sh) from the repository root with Go and `protoc` installed. Review the generated diff against both Management and client compatibility requirements.
