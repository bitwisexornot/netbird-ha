# nblink

`nblink` forwards local ports into a NetBird network from an unprivileged
process. It runs the client in userspace mode, so there is no TUN device to
create and no elevated privileges to grant. That lets it run on managed
machines and in rootless containers where the normal client cannot.

Overlay names on the upstream side are resolved inside the tunnel, so
`/etc/resolv.conf` is never touched.

## Install

Download the archive for your platform, extract it, and run the binary. There
is no installer and no service to register.

## Use

A forward is one self-describing argument, and the flag repeats:

```sh
nblink --forward 'http://8080=https://grafana.internal'
```

The scheme on the left selects the listener type. The right side is the
upstream reached over the network. Giving only a port binds loopback, so the
example above listens on `127.0.0.1:8080`.

Without a setup key, `nblink` opens a browser to log in and prints the URL so
it also works over SSH.

```sh
# several forwards from one session
nblink --forward 'http://8080=https://grafana.internal' \
       --forward 'http://9090=https://prometheus.internal'

# non-interactive
nblink --forward 'http://8080=https://grafana.internal' --setup-key "$NB_SETUP_KEY"

# check the configuration without touching the network
nblink --forward 'http://8080=https://grafana.internal' --check
```

Port `0` asks the operating system for a free port. The address actually bound
is printed at startup.

## Native unattended execution

Keep the setup key in a restricted file readable by the service user. A
persistent, private state directory preserves the peer identity across
restarts. Give each replica its own state directory.

```sh
nblink --forward 'http://8080=https://grafana.internal' \
  --setup-key file:/etc/nblink/setup-key \
  --state-dir /var/lib/nblink
```

The example binds to loopback. For a shared listener, explicitly configure
the non-loopback bind, the allowed host names and the firewall restrictions.
Every caller uses the forwarder's peer identity. See [Limits](#limits).

## Configuration

| Flag | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `--forward` | `NB_FORWARD` | | Forward spec, repeatable. Comma separated in the environment. |
| `--setup-key` | `NB_SETUP_KEY` | | Non-interactive login. Accepts a `file:` prefix. |
| `--management-url` | `NB_MANAGEMENT_URL` | NetBird cloud | Management server. |
| `--hostname` | `NB_HOSTNAME` | host name | Peer name in the network. |
| `--state-dir` | `NB_STATE_DIR` | memory | Where identity and state persist. |
| `--log-level` | `NB_LOG_LEVEL` | `info` | Log level. |
| `--allow-public-bind` | `NB_ALLOW_PUBLIC_BIND` | `false` | Required before binding a non-loopback address. |
| `--allowed-host` | `NB_ALLOWED_HOST` | | Extra name a listener accepts in `Host`, repeatable. Comma separated in the environment. |
| `--no-browser` | `NB_NO_BROWSER` | `false` | Print the login URL instead of opening a browser. |
| `--check` | `NB_CHECK` | `false` | Validate, print the effective forwards, exit. |

A secret given as `file:/path` is read from a file accessible only to the
process account and the operator responsible for the credential.

## Limits

`nblink` only dials out. It refuses inbound connections and does not reach the
host's own network, so the peer cannot become a route into the machine it runs
on.

A loopback forward answers only requests whose `Host` names the loopback
interface or a name listed with `--allowed-host`, and refuses any request a
browser marks as belonging to another page, through either a cross-origin
`Origin` or a cross-site `Sec-Fetch-Site`. A page the user visits can point its
own hostname at `127.0.0.1` or embed the address directly, and without those
checks the browser could reach the upstream through this listener under the
peer's identity. Ordinary callers send neither header and are unaffected.

A public forward applies the same checks, and also accepts any IP address in
`Host`, since a page cannot rebind an address. The `Host` check matters there
too: a port forwarded to the host's loopback is reached by a
rebound page with a matching `Origin`, and its unlisted name is the only thing
that gives it away.

A name listed with `--allowed-host` is trusted rather than merely permitted,
and the list applies to every forward in the process, loopback ones included.
`Host` is the one signal a rebound page cannot forge, and listing a name gives
that up for it: a page served on that name can resolve it to the listener and
send a matching `Host` and `Origin`, which the browser then marks same-origin.
List only names you control, and prefer a fully qualified one, since a
single-label name can be answered by anything on the local network.

A forward on `0.0.0.0` listens on IPv4 only, and one on `::` on IPv6 only.

`nblink` does not ask the local router for a port mapping through UPnP,
NAT-PMP or PCP, since an unprivileged forwarder should not reconfigure the
network it runs on. Connections are still established through hole punching
or the relay. Set `NB_DISABLE_NAT_MAPPER=false` to allow it.

A browser too old to send `Sec-Fetch-Site`, which browsers have sent since
2020, can still reach a loopback forward with an embedded no-cors GET.

Userspace mode carries TCP, UDP and ping only. It cannot act as an exit node or
a routing peer and does not take over system DNS. Ports below 1024 need
privileges the process usually does not have, though some container runtimes
lower that boundary.

This build forwards HTTP. The `tcp`, `udp` and `socks5` schemes are reserved by
the grammar and rejected with a message saying so, so adding them later needs
no change to how a forward is written.
