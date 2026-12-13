# Reverse-proxy access E2E tests

Use the [native QEMU test instructions](../README.md) to compile the binaries and include the combined server, reverse proxy, native NGINX and reverse proxy test binary. The guest harness starts these components over a private bridge and provisions routes through the management API.

The suite checks inherited service authentication, anonymous bypass, blocked paths, longest-prefix precedence, credential stripping, live action updates, service restrictions, deletion, and private-service bypass rejection. Upstream request markers distinguish actual forwarding from proxy-generated responses and verify that denied requests do not arrive at the backend. Dashboard browser coverage runs through its own qualification fixtures.
