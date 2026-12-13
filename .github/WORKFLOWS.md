<!-- .github/WORKFLOWS.md | rev 1.0.0 -->
<!-- Copyright 2024-2027 Brian Verre, All Rights Reserved. -->

# Fork workflow controls

| Check | Trigger and scope |
| --- | --- |
| Title and protobuf version checks | Ready pull requests in `bitwisexornot/netbird-ha`. Read pull request metadata and generator headers. |
| Lint and spelling | Ready pull requests in this fork. Native analyzers run with read-only access on GitHub-hosted runners. |
| Dependency license checks | Ready pull requests changing the module inputs or license workflow, and matching pushes to fork `main`. |
| Mobile and WASM build checks | Manual dispatch on fork `main`. Build-only checks with no release or package upload. |
| Project tests | Run the documented full-system QEMU entry point on a reviewer-controlled host with locally staged inputs. Attach redacted, commit-linked evidence to the stage review. |

Stage branch automation is limited to the retained static checks after a pull request leaves draft. The jobs use read-only permissions and pinned GitHub Actions. Checkout steps discard the GitHub credential. Retained actions run as native JavaScript or tooling on the selected runner. Inherited Codespell ran as a Docker action and has been replaced by a pinned native Codespell command.

Pushing a stage branch and opening its draft PR are separate operations. Before both, check the effective push and PR workflow definitions at the current base and proposed head. GitHub can evaluate different refs per event. The inherited fork definitions were audited and contained no `pull_request_target` or wildcard non-main branch push path that could run a release, image build or dispatch for an untagged stage branch. Recheck if the base changes. Avoid enabling repository secrets, adding a persistent privileged PR runner, creating a staging tag, or running a workflow dispatch as part of phase publication. [GitHub Actions event documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)
