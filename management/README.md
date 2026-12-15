<!-- README.md | management | rev 2.0.0 -->

# NetBird HA Management

Management synchronizes peer configuration and access policy. This fork requires an external identity authority. Legacy identity configuration, local user bootstrap, interactive proxy sign-in and new personal access token or setup key issuance are unavailable.

## Deployment

For a site installation, follow the [native installer guide](../infrastructure_files/native/INSTALLER.md). The [Combined service](../combined/cmd/config.go) uses YAML and reads its verification profile from `server.identity`. Standalone Management uses JSON and reads the profile from `Identity`.

To prepare a standalone node, start from [management.example.json](../infrastructure_files/native/management.example.json). Replace every placeholder, including public endpoints, the private relay secret and the data encryption key. Keep an existing encryption key across upgrades and replicas. Do not generate a replacement for an existing database.

- Store the completed configuration in `/etc/netbird-ha/secrets/management.json`. Restrict the directory to approved service principals. Use mode `0400` or `0600` for the configuration and its secrets, owned by the account that reads them.
- Set the issuer, tenant, dashboard and client origins and HTTPS verification key URL to their exact agreed values. Install the corresponding CA bundle at `/etc/netbird-ha/trust/issuer.pem` with administrator-controlled write access. Keep the authority’s private signing keys off the Management nodes.
- Set `ManagementHAConfigFile` to `/etc/netbird-ha/secrets/management-ha.yaml`. Use the [HA example](../infrastructure_files/native/management-ha.example.yaml) to reference private Management and event PostgreSQL connection files and the Redis URL file. Verify database TLS and hostname validation before starting a node.
- The example binds to loopback. Terminate external TLS at the trusted edge and forward HTTP and gRPC to that listener. Expose only the required routes.

Run as the designated service account with a writable data directory. Use `netbird-mgmt management --help` to inspect the flags for your build. Listener flags may override file settings.

```sh
netbird-mgmt management --config /etc/netbird-ha/secrets/management.json --log-file console
```

An empty HTTP 204 from `GET /api/health/management` confirms the handler is reachable. Check database, key refresh and authenticated authorization separately.

## Protocol development

Use the [shared protobuf generator](../shared/management/proto/generate.sh) from the repository root with Go and `protoc` installed. Review the generated diff against both Management and client compatibility requirements.
