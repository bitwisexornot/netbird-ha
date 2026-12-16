<!-- README.md|signal/README.md|rev 4.0.0 -->

# netbranch Signal Server

This is a netbranch signal-exchange server and client library to exchange
connection information between netbranch peers

## Command Options

The CLI accepts the following options.

```shell
start Netbird Signal Server daemon

Usage:
  netbranch-signal run [flags]

Flags:
  -h, --help                        help for run
      --letsencrypt-domain string   a domain to issue Let's Encrypt certificate for. Enables TLS using Let's Encrypt. Will fetch and renew certificate, and run the server with TLS
      --letsencrypt-listen-address string   address of the separate Let's Encrypt challenge listener, used when --port is not 443. Set it empty when public port 443 is forwarded to --port, which answers the challenges itself (default ":443")
      --port int                    Primary port (443 with TLS, otherwise 80)
      --ssl-dir string              server ssl directory location. *Required only for Let's Encrypt certificates. (default "/var/lib/netbranch/")
      --cert-file string            Location of your SSL certificate. Can be used when you have an existing certificate and don't want a new certificate be generated automatically. If letsencrypt-domain is specified this property has no effect
      --cert-key string             Location of your SSL certificate private key. Can be used when you have an existing certificate and don't want a new certificate be generated automatically. If letsencrypt-domain is specified this property has no effect

Global Flags:
      --log-file string    sets Netbird log path. If console is specified the the log will be output to stdout (default "/var/log/netbranch/signal.log")
      --log-level string    (default "info")
```

## Run Signal as a native service

Build the `./signal` package as a native executable on the build host and
install it into the selected guest. For a split deployment, set the Management
advertisement to the TLS endpoint served by Signal.

```sh
netbranch-signal run --port 8443 --listen-host-file /etc/netbranch/private/signal.bind --log-file console \
  --cert-file /etc/netbranch/tls/fullchain.pem --cert-key /etc/netbranch/tls/key.pem
```

Signal and metrics bind independently to `127.0.0.1` unless explicitly selected.
For a private listener, place one canonical IP address, for example
`192.0.2.15`, in the absolute path supplied to `--listen-host-file`.
Use a regular file owned by root or the service user with mode 0400 or 0600.
The address may end in one LF. Supply the port separately. DNS names, wildcard
addresses, IPv6 zones and multiple addresses are refused. The automatic ACME
challenge listener follows the primary IP. When a separate metrics IP is
necessary, provide `--metrics-host-file` with the same protections and
firewall it to the collector. Inherited NB_ variables cannot select Signal
flags or a diagnostic listener. Put reviewed options directly in the service
unit. The packaged unit starts on loopback port 8443 without a remote
listener. For a managed network, install a root-owned drop-in under
`/etc/systemd/system/netbranch-signal.service.d/` with a `[Service]` header,
an empty `ExecStart=` to clear the local command and a second `ExecStart=`
containing the complete reviewed TLS and peer-auth invocation. Reload systemd,
restart the service and check the actual bind addresses. Files under
`/etc/default` no longer select Signal flags.

For [Signal HA](../docs/ha-parity/stage04-signal-configuration.md), add the protected HA profile, trusted Management public keys and `--peer-auth-required`. Use `--help` for the available peer-auth and certificate settings. The
[combined parity fixture](../infrastructure_files/README.md) starts its own
Signal service through the native combined binary.

## Metrics

The Signal Server exposes the following metrics in Prometheus format:

### Application Metrics

- **active_peers**: A Gauge metric that tracks the number of active peers
  connected to the server.
- **peer_connection_duration_seconds**: A Histogram metric that measures the
  duration a peer was connected in seconds.
- **registrations_total**: A Counter metric that counts the total number of peer
  registrations.
- **deregistrations_total**: A Counter metric that counts the total number of
  peer deregistrations.
- **registration_failures_total**: A Counter metric that counts the total number
  of failed peer registrations. Possible
  labels:
  - `error`: The type of error that caused the registration failure (
      e.g., `missing_id`, `missing_meta`, `failed_header`).
- **registration_delay_milliseconds**: A Histogram metric that measures the time
  it took to register a peer in
  milliseconds.
- **get_registration_delay_milliseconds**: A Histogram metric that measures the time
  it took to get a peer registration in
  milliseconds.
- **messages_forwarded_total**: A Counter metric that counts the total number of
  messages forwarded between peers.
- **message_forward_failures_total**: A Counter metric that counts the total
  number of failed message forwards between
  peers. Possible labels:
  - `type`: The type of failure (
      e.g., `error`, `not_connected`, `not_registered`).
- **message_forward_latency_milliseconds**: A Histogram metric that measures the
  latency of message forwarding between
  peers in milliseconds.

### Endpoint

The metrics are exposed in Prometheus format on the `/metrics` endpoint. By
default, the server listens on port `9090`,
so the full endpoint would be:

> http://<server_ip>:9090/metrics

## For development purposes:

The project uses gRpc library and defines service in protobuf file located in:
```proto/signalexchange.proto```

To build the project you have to do the following things.

Install golang gRpc tools:

```bash
#!/bin/bash
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.26
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.1
```

Generate gRpc code:

```bash
#!/bin/bash
protoc -I proto/ proto/signalexchange.proto --go_out=. --go-grpc_out=.
```
