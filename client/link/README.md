<!-- README.md | client/link/README.md | rev 1.0.0 -->
# nblink

Only local configuration checks are available in this build. Link has no approved interactive audience or machine credential. Starting an overlay session fails before network access. Do not supply a setup key, password, portal token or another client’s profile.

```sh
nblink --check --forward 'http://8080=https://grafana.internal'
```

This checks the local forwarding syntax. It does not test access to the target service or grant network access. Use the [native client](../PORTAL.md) for a user session.
