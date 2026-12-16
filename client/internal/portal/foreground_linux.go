// foreground_linux.go|client/internal/portal/foreground_linux.go|rev 4.0.0
//go:build linux && !android

package portal

import (
	"context"
	"os"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	logind     = "org.freedesktop.login1"
	properties = "org.freedesktop.DBus.Properties"
)

// Bind the actual logind user object as well as the session. An active
// background or remote session is insufficient to authorize a local prompt.
func localSession(state map[string]dbus.Variant, uid uint32, displayOnly bool) bool {
	var owner struct {
		UID  uint32
		Path dbus.ObjectPath
	}
	// GetAll may decode the (uo) tuple into []any. Store checks the
	// tuple arity and field types before comparing the current UID.
	user, ok := state["User"]
	if !ok || user.Store(&owner) != nil || owner.UID != uid ||
		!owner.Path.IsValid() || owner.Path == "/" {
		return false
	}
	switch state["Type"].Value() {
	case "tty":
		if displayOnly || state["TTY"].Value() == "" || state["TTY"].Signature().String() != "s" {
			return false
		}
	case "x11", "wayland":
	default:
		return false
	}
	return state["Active"].Value() == true && state["Remote"].Value() == false &&
		state["Class"].Value() == "user" && state["LockedHint"].Value() == false
}

// A graphical application may run in its user's service manager. Only its
// own graphical display session is eligible in that case. A broken bus,
// permission error or timeout must never switch the source of authority.
func displayPath(ctx context.Context, bus *dbus.Conn, manager dbus.BusObject, uid uint32) (dbus.ObjectPath, error) {
	var user dbus.ObjectPath
	var display dbus.Variant
	var active struct {
		ID   string
		Path dbus.ObjectPath
	}
	if manager.CallWithContext(ctx, logind+".Manager.GetUser", 0, uid).Store(&user) != nil ||
		bus.Object(logind, user).CallWithContext(ctx, properties+".Get", 0, logind+".User", "Display").Store(&display) != nil ||
		display.Store(&active) != nil || !active.Path.IsValid() || active.Path == "/" {
		return "", ErrStale
	}
	return active.Path, nil
}

func foregroundProbe(ctx context.Context) (func() bool, func(), error) {
	return sessionProbe(ctx, uint32(os.Geteuid()), uint32(os.Getpid()))
}

// ApprovalForeground verifies the daemon's kernel-authenticated caller
// directly with logind, without trusting a UI-provided session marker.
func ApprovalForeground(ctx context.Context, uid uint32, pid int32) bool {
	if pid <= 0 {
		return false
	}
	probe, stop, err := sessionProbe(ctx, uid, uint32(pid))
	if err != nil {
		return false
	}
	defer stop()
	return probe()
}
func sessionProbe(ctx context.Context, uid, pid uint32) (func() bool, func(), error) {
	bus, err := dbus.Connect("unix:path=/run/dbus/system_bus_socket", dbus.WithContext(ctx))
	if err != nil {
		return nil, nil, ErrStale
	}
	manager := bus.Object(logind, "/org/freedesktop/login1")
	initial, stop := context.WithTimeout(ctx, time.Second)
	defer stop()

	var path dbus.ObjectPath
	displayOnly := false
	if err := manager.CallWithContext(initial, logind+".Manager.GetSessionByPID", 0, pid).Store(&path); err != nil {
		reason, ok := err.(dbus.Error)
		if !ok || reason.Name != logind+".NoSessionForPID" {
			_ = bus.Close()
			return nil, nil, ErrStale
		}
		displayOnly = true
		path, err = displayPath(initial, bus, manager, uid)
		if err != nil {
			_ = bus.Close()
			return nil, nil, ErrStale
		}
	}
	session := bus.Object(logind, path)
	return func() bool {
		query, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		defer cancel()
		var state map[string]dbus.Variant
		var sleep dbus.Variant
		return session.CallWithContext(query, properties+".GetAll", 0, logind+".Session").Store(&state) == nil &&
			localSession(state, uid, displayOnly) &&
			manager.CallWithContext(query, properties+".Get", 0, logind+".Manager", "PreparingForSleep").Store(&sleep) == nil && sleep.Value() == false
	}, func() { _ = bus.Close() }, nil
}
