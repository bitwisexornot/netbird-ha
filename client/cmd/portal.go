// portal.go | client/cmd/portal.go | rev 2.0.0
package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/bitwisexornot/netbranch/client/internal/portal"
	"golang.org/x/term"
)

// Open the controlling terminal, never stdin. Restore the original console
// state even if a signal interrupts ReadPassword while echo is disabled.
func terminalPrompt(ctx context.Context, origin, subject string) (portal.Credentials, error) {
	var c portal.Credentials
	in, out := "/dev/tty", "/dev/tty"
	if runtime.GOOS == "windows" {
		in, out = "CONIN$", "CONOUT$"
	}
	input, err := os.OpenFile(in, os.O_RDWR, 0)
	if err != nil {
		return c, errors.New("interactive enrollment requires a controlling terminal")
	}
	defer input.Close()
	output, err := os.OpenFile(out, os.O_WRONLY, 0)
	if err != nil {
		return c, errors.New("interactive enrollment requires a controlling terminal")
	}
	defer output.Close()
	fd := int(input.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return c, errors.New("interactive enrollment requires a secure terminal")
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer func() {
		if err := term.Restore(fd, state); err != nil {
			fmt.Fprintln(output, "Warning: could not restore terminal settings.")
		}
	}()
	fmt.Fprintf(output, "Sign in at %s\nAccount %s\n", origin, subject)
	for i, field := range []*string{&c.Username, &c.Password, &c.TOTP} {
		if err := ctx.Err(); err != nil {
			return portal.Credentials{}, err
		}
		fmt.Fprint(output, []string{"Username (hidden): ", "Password: ", "Current unused one-time code (required): "}[i])
		b, err := portal.ReadHidden(ctx, input)
		if err != nil {
			clear(b)
			if ctx.Err() != nil {
				return portal.Credentials{}, ctx.Err()
			}
			return portal.Credentials{}, errors.New("secure terminal input failed")
		}
		*field = string(b)
		clear(b)
		fmt.Fprintln(output)
	}
	return c, nil
}

func daemonEnrollment(ctx context.Context, origin, operation string, extend bool, submit func(context.Context, string) error) error {
	if daemonAddr != "unix:///var/run/netbranch.sock" && daemonAddr != "unix:///run/netbranch.sock" && daemonAddr != "npipe://netbranch" {
		return errors.New("native enrollment requires the protected system daemon socket or pipe")
	}
	return portal.InteractiveHandoff(ctx, origin, operation, extend, terminalPrompt, submit)
}
