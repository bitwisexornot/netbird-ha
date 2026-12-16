# desktop-bundle.sh|.github/scripts/desktop-bundle.sh|rev 3.0.0
# Use only the exact UI source tree and Wails replacement selected by go.mod.
set -euo pipefail
umask 022
test "$(node -v)" = v24.24.0
test "$(go env GOVERSION)" = go1.26.10
module="$(go mod download -json github.com/wailsapp/wails/v3 | jq -er '
    select(.Path=="github.com/netbirdio/wails/v3" and
           .Version=="v3.0.0-beta.3.0.20261028091752-cfa103160796" and
           .Sum=="h1:+21hEHg5uXZiYP7vpEH3Eo3jk5anmynYRUq5dPGErxw=") | .Dir')"
(cd "$module" && go build -trimpath -buildvcs=false -mod=readonly -o "$RUNNER_TEMP/wails3" ./cmd/wails3)
for run in desktop repeat; do
    root="$RUNNER_TEMP/desktop-$run"
    git worktree add --detach "$root" HEAD
    (
        cd "$root/client/ui"
        # Source inspection precedes the first real frontend build. Point
        # go:embed only in the generator's virtual filesystem to the tracked
        # Vite entry point. Neither the compiler nor lint receives this overlay.
        test ! -e frontend/dist
        jq -n --arg virtual "$PWD/frontend/dist/index.html" --arg source "$PWD/frontend/index.html" \
            '{Replace:{($virtual):$source}}' > "$RUNNER_TEMP/analysis.json"
        "$RUNNER_TEMP/wails3" generate bindings -f "-overlay=$RUNNER_TEMP/analysis.json" -clean=true -ts
        cd frontend
        test -d bindings/github.com/bitwisexornot/netbranch/client/ui
        echo "bcce2f3a39fc403f354e68d9ac0e80e25268dd65fe9db1c5041a5ed9520b4139  pnpm-lock.yaml" | sha256sum -c -
        test "$(corepack pnpm --version)" = 11.4.0
        corepack pnpm install --frozen-lockfile
        corepack pnpm run build
        test -s dist/index.html
        test -n "$(find dist -type f -name '*.js' -print -quit)"
        test -z "$(find dist ! -type d ! -type f -print -quit)"
        git diff --exit-code -- package.json pnpm-lock.yaml
        tar --sort=name --mtime=@0 --numeric-owner --owner=0 --group=0 \
            --mode=u=rwX,go=rX -cf "$RUNNER_TEMP/$run.tar" dist
    )
    git worktree remove --force "$root"
done
cd "$RUNNER_TEMP"
cmp desktop.tar repeat.tar
sha256sum desktop.tar repeat.tar
echo "sha256=$(sha256sum desktop.tar | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
