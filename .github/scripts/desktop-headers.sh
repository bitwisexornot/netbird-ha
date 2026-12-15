# desktop-headers.sh|.github/scripts/desktop-headers.sh|rev 3.0.0
# Native preprocessing for both supported Linux desktop build selections.
set -euo pipefail
packages=(pkg-config libgtk-4-dev libwebkitgtk-6.0-dev libgtk-3-dev
          libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libgl1-mesa-dev
          xorg-dev libpcap-dev)
sudo apt-get update
for package in "${packages[@]}"; do
    apt-cache show --no-all-versions "$package" >/dev/null
done
sudo apt-get install -y --no-install-recommends "${packages[@]}"
pkg-config --modversion gtk4 webkitgtk-6.0 gtk+-3.0 gdk-3.0 webkit2gtk-4.1 x11 libpcap
