# Testing in QEMU

Use the [native integration harness](../tests/integration/README.md) for runtime checks. Keep guest image and artifact checksums, scope, versions, build inputs, and nonsecret evidence with each test result.

The legacy fork contained seven Signal and seven management integration scenarios. The [historical source](https://github.com/bitwisexornot/netbird-ha/tree/f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442/tests/integration) preserves the original assertion names. The [phase audit](ha-parity/feature-contracts.md) maps all 14 to replacement runtime assertions. Direct database/cache writes and infrastructure startup alone cannot demonstrate client-visible policy propagation or failover.

A disconnected guest, missing required binary, expired readiness wait, or failed cleanup must fail its declared check. Track required cases separately from optional integration suites that need extra staged dependencies. Keep authorization headers, setup keys, issuer bootstrap passwords, and database credentials out of logs and committed configuration.
