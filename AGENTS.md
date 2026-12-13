<!-- AGENTS.md | rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# NetBird HA engineering instructions

This repository is the active-active Management and Signal fork at `bitwisexornot/netbird-ha`. The owner approved the staged NetBird 0.85.1 parity work and stage PRs to this fork. Use the current stage brief, its pinned source revisions and dependency inputs, and the actual destination branch. Keep upstream licenses and attribution. Consult the upstream contribution process for any separately requested upstream change.

## Build and verification

- Keep development, builds, tests and deployment free of Docker, Compose, Docker-based GitHub Actions and container test harnesses. Preserve an upstream test's observable assertion when converting its fixture.
- Compile C, C++ and CGO code on the host at `-O1`, with at most eight concurrent build jobs shared across the stage. Use the ordinary Go optimizer and bound Go build jobs. Build against an ABI available in the selected guest.
- Run unit, race, integration, privileged and browser tests inside full-system QEMU guests. Follow the pinned Debian 13 amd64 procedure in [CONTRIBUTING.md](CONTRIBUTING.md). Report separately any Ubuntu 26.04 or other platform execution. Host Git and static build diagnostics do not establish runtime qualification.
- Use file-backed configuration and protected secret inputs. Preserve the disabled-HA single-node behavior and the enabled-HA security requirements. Record an explicit upgrade contract for every intentional legacy configuration change.
- Modify protobuf and OpenAPI sources and regenerate their outputs with the established versions. Keep protocol numbers, authentication checks, migration ownership and shutdown ordering explicit. Ensure retries and concurrent HA activity preserve data and ownership invariants.

## Stage handoff

Use a stage-specific branch and draft PR to the agreed fork base. Keep required verification and all open issues visible in the PR body. Overlay code before publication where necessary to ensure the branch has no active container, release or cross-repository workflows. See [workflow controls](.github/WORKFLOWS.md). Record the tested revision, artifact hashes, guest image identity and evidence. Replay each Git mailbox on its stated base and verify the resulting tree. Preserve all earlier stage records and remove only completed work from the continuation brief.
