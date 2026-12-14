# MCP E2E tests

Use the [native QEMU test instructions](../README.md) to compile the binaries and include the combined server and MCP test binary. The guest harness enables the MCP endpoint and boots the embedded IdP.

The suite exercises read and write tools with a personal access token and an OAuth-issued token. It verifies group creation and deletion through the REST API and covers refresh, revocation, broker-token scope, read-only consent and authorization code replay rejection. The browser helper retains cookies and routes the embedded IdP's local issuer through the guest's allocated listener.
