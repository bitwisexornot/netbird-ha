# NetBird Management

Management owns account state, peer enrollment, policy, and the network-map API. Run the native binary and use file-based service configuration. See [the native build and deployment guide](../docs/BUILD_DEPLOY.md) and [QEMU tests](../docs/TESTING.md). The Stage 01 smoke uses the combined server and embedded SQLite in a disposable guest. Multi-node or production Management deployments require the subsequent HA and installer gates.
