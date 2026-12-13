<!-- TESTING.md|docs/TESTING.md|rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->
# Testing in QEMU

Use the [native integration harness](../tests/integration/README.md) for runtime checks. Keep guest image and artifact checksums, scope, versions, build inputs, and nonsecret evidence with each test result.

The legacy fork contained seven Signal and seven management integration scenarios. The [historical source](https://github.com/bitwisexornot/netbird-ha/tree/f1cf7f6b9d91ffd17aeb83f81ee61c351cd88442/tests/integration) preserves the original assertion names. The [phase audit](ha-parity/feature-contracts.md) maps all 14 to replacement runtime assertions. Direct database/cache writes and infrastructure startup alone cannot demonstrate client-visible policy propagation or failover.

A disconnected guest, missing required binary, expired readiness wait, or failed cleanup must fail its declared check. Track required cases separately from optional integration suites that need extra staged dependencies. Keep authorization headers, setup keys, issuer bootstrap passwords, and database credentials out of logs and committed configuration.

## Reproduce a qualification lane

1. Select the topology and case manifest for the lane you need. The qualification evidence index maps each result to its guest fixture, release artifact and command. [Evidence index](ha-parity/stage08-evidence.md)
2. Check out the recorded Git tree and build its product and Go test executables on the host. Use `go test -c` for test executables. Keep the manifest's package-relative data beside executables that read it. Use the recorded tags and options for race instrumentation and privileged network tests. [Build setup](BUILD_DEPLOY.md) · [Privileged tests](testing-privileged.md) · [Native end-to-end suites](../e2e/README.md)
3. Prepare a local artifact directory with the staged executables, exact dependency inputs and required guest files. Use the compiled dependency archive for the pinned cached binaries and supply PostgreSQL and its required Debian libraries separately. Set up disposable credentials and private file permissions as specified by the selected guest fixture.
4. Run with the locked guest image and a fresh output directory. Reproduce the indicated acceleration mode and provision the specified guest memory and virtual CPUs.

   ```sh
   python3 tests/integration/qemu/run.py \
     --image /verified/debian-13-genericcloud-amd64.qcow2 \
     --image-sha256 "$(awk '!/^#/ {print $1}' tests/integration/qemu/debian13-amd64.image.sha256)" \
     --topology /fixtures/selected-topology.json \
     --artifacts /staging/selected-lane \
     --output /evidence/new-run \
     --accel tcg
   ```

Review the runner's `run.json` and the redacted guest action logs together. Record the actual action exit and named case outcome. A prior-stage result or a narrower successful action can support a specific assertion when identified by its own build and topology. Required cases missing from the release rerun remain visible in the qualification record.
