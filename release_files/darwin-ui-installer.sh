#!/bin/sh

export PATH=$PATH:/usr/local/bin:/opt/homebrew/bin

# Only an explicitly supplied matching distribution is eligible.
if ! command -v netbranch >/dev/null 2>&1; then
  echo "Install the matching NetBranch daemon before installing the desktop UI." >&2
  exit 1
fi
NB_UI_VERSION=${1-}
NB_VERSION=$(netbranch version) || exit 1
if [ -z "$NB_UI_VERSION" ] || [ "$NB_UI_VERSION" != "$NB_VERSION" ]; then
  echo "The installed daemon and the NetBranch desktop UI must have the same version." >&2
  exit 1
fi
osascript -e 'quit app "Netbranch UI"' 2> /dev/null || true
netbranch service stop 2> /dev/null || true
netbranch service uninstall 2> /dev/null || true

# start netbranch daemon service
echo "Starting NetBranch daemon"
netbranch service install 2> /dev/null || true
netbranch service start || true

# start app
open /Applications/Netbranch\ UI.app
