// foreground_linux.go|client/internal/portal/foreground_linux.go|rev 2.0.0
//go:build linux && !android

package portal

import (
	"context"
	"github.com/godbus/dbus/v5"
	"os"
	"time"
)

// The foreground process uses the fixed system bus. It never accepts an
// activity or unlock claim supplied in a daemon RPC or UI callback.
func foregroundProbe(ctx context.Context) (func() bool, func(), error) {
	const service = "org.freedesktop.login1"
	const props = "org.freedesktop.DBus.Properties"
	bus, err := dbus.Connect("unix:path=/run/dbus/system_bus_socket", dbus.WithContext(ctx))
	if err != nil {
		return nil, nil, ErrStale
	}
	manager := bus.Object(service, "/org/freedesktop/login1")
	initial, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	var path dbus.ObjectPath
	if manager.CallWithContext(initial, service+".Manager.GetSessionByPID", 0, uint32(os.Getpid())).Store(&path) != nil {
		// Graphical applications may run in a per-user systemd service.
		// Ask logind for that same UID's display session, never an arbitrary one.
		var user dbus.ObjectPath
		var display dbus.Variant
		var active struct {
			ID   string
			Path dbus.ObjectPath
		}
		if manager.CallWithContext(initial, service+".Manager.GetUser", 0, uint32(os.Geteuid())).Store(&user) != nil ||
			bus.Object(service, user).CallWithContext(initial, props+".Get", 0, service+".User", "Display").Store(&display) != nil ||
			display.Store(&active) != nil || !active.Path.IsValid() || active.Path == "/" {
			_ = bus.Close()
			return nil, nil, ErrStale
		}
		path = active.Path
	}
	session := bus.Object(service, path)
	return func() bool {
		query, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		defer cancel()
		var state map[string]dbus.Variant
		var sleep dbus.Variant
		return session.CallWithContext(query, props+".GetAll", 0, service+".Session").Store(&state) == nil &&
			state["Active"].Value() == true && state["LockedHint"].Value() == false &&
			manager.CallWithContext(query, props+".Get", 0, service+".Manager", "PreparingForSleep").Store(&sleep) == nil && sleep.Value() == false
	}, func() { _ = bus.Close() }, nil
}
