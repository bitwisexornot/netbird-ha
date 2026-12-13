<!-- .github/WORKFLOWS.md | rev 1.0.0 -->

# Fork workflow controls

| Check | Trigger and scope |
| --- | --- |
| Title and protobuf version checks | Ready pull requests in `bitwisexornot/netbird-ha`. Read pull request metadata and generator headers. |
| Lint and spelling | Ready pull requests in this fork. Native analyzers run with read-only access on GitHub-hosted runners. |
| Dependency license checks | Ready pull requests changing the module inputs or license workflow, and matching pushes to fork `main`. |
| Mobile and WASM build checks | Manual dispatch on fork `main`. Build-only checks with no release or package upload. |
| Project tests | Run the documented full-system QEMU entry point on a reviewer-controlled host with verified local fixture inputs. Attach redacted, commit-linked evidence to the pull request. |

Pull request branches run the retained static checks after a pull request leaves draft. The jobs use read-only permissions and pinned GitHub Actions. Checkout steps discard the GitHub credential. Retained actions run as native JavaScript or tooling on the selected runner, including the pinned native Codespell command.

Review the effective push and pull request workflows at the current base and proposed head before publishing. GitHub can evaluate different refs per event. The audited fork definitions have no `pull_request_target` or wildcard non-main push path that publishes a release or image for an untagged branch. Recheck if the base changes. [GitHub Actions event documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)
