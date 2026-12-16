// foreground_linux_test.go|client/internal/portal/foreground_linux_test.go|rev 4.0.0
//go:build linux && !android

package portal

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestLocalSession(t *testing.T) {
	owner := struct {
		UID  uint32
		Path dbus.ObjectPath
	}{1001, "/org/freedesktop/login1/user/_1001"}
	props := map[string]dbus.Variant{"User": dbus.MakeVariant(owner), "Type": dbus.MakeVariant("tty"), "TTY": dbus.MakeVariant("pts/2"), "Class": dbus.MakeVariant("user"), "Active": dbus.MakeVariant(true), "Remote": dbus.MakeVariant(false), "LockedHint": dbus.MakeVariant(false)}
	if !localSession(props, 1001, false) || localSession(props, 1002, false) || localSession(props, 1001, true) {
		t.Fatal("foreground identity binding")
	}
	props["User"] = dbus.MakeVariant([]any{owner.UID, owner.Path})
	if !localSession(props, 1001, false) {
		t.Fatal("rejected decoded logind user tuple")
	}
	for k, v := range map[string]any{"Remote": true, "Active": false, "LockedHint": true, "Class": "background", "Type": "unspecified", "TTY": "", "User": uint32(1001)} {
		orig := props[k]
		delete(props, k)
		if localSession(props, 1001, false) {
			t.Fatalf("missing %s", k)
		}
		props[k] = dbus.MakeVariant(v)
		if localSession(props, 1001, false) {
			t.Fatalf("invalid %s", k)
		}
		props[k] = orig
	}
	props["Type"] = dbus.MakeVariant("wayland")
	delete(props, "TTY")
	if !localSession(props, 1001, true) {
		t.Fatal("missing graphical session")
	}
}
