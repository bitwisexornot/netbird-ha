//go:build e2e && linux

// Package harness exercises staged native NetBranch binaries in a full-system
// QEMU Linux guest. Tests start isolated process state and private virtual links,
// then call the same public interfaces as ordinary peers and API clients.
package harness
