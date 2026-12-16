//go:build linux

package main

import _ "embed"

// 24x24: GTK4 menu rows render 22–48 px with no downscaling.

//go:embed assets/netbranch-menu-dot-connected.png
var iconMenuDotConnected []byte

//go:embed assets/netbranch-menu-dot-connecting.png
var iconMenuDotConnecting []byte

//go:embed assets/netbranch-menu-dot-error.png
var iconMenuDotError []byte

//go:embed assets/netbranch-menu-dot-idle.png
var iconMenuDotIdle []byte

//go:embed assets/netbranch-menu-dot-offline.png
var iconMenuDotOffline []byte
