// Package guestcap names the capabilities a guest-init binary declares, so
// the host can refuse a feature the installed guest-init does not implement.
//
// guest-init carries each marker as a literal string in its binary (it prints
// them for --capabilities, which keeps the linker from dropping them); the
// host looks for the bytes before it starts a VM that needs the capability.
package guestcap

// PersistentUpper is declared by a guest-init that understands
// matchlock.overlay.persistent=1: it installs its own runtime and the CA from
// the bootstrap disk and resets protected paths (--rootfs-protect). An older
// guest-init would start the binaries stored in a reused upper instead.
const PersistentUpper = "matchlock-guest-init-cap:persistent-upper-v1"

// All lists every capability marker guest-init declares.
var All = []string{PersistentUpper}
