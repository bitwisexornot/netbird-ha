// portal.go | client/cmd/portal.go | rev 1.0.0
package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/netbirdio/netbird/client/internal/portal"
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
	defer term.Restore(fd, state)
	fmt.Fprintf(output, "Sign in at %s\nAccount %s\n", origin, subject)
	type answer struct {
		b   []byte
		err error
	}
	for i, field := range []*string{&c.Username, &c.Password, &c.TOTP} {
		if err := ctx.Err(); err != nil {
			return portal.Credentials{}, err
		}
		fmt.Fprint(output, []string{"Username (hidden): ", "Password: ", "One-time code (blank if unused): "}[i])
		done := make(chan answer)
		go func() {
			b, err := term.ReadPassword(fd)
			select {
			case done <- answer{b, err}:
			case <-ctx.Done():
				clear(b)
			}
		}()
		select {
		case result := <-done:
			if result.err != nil {
				clear(result.b)
				return portal.Credentials{}, errors.New("secure terminal input failed")
			}
			*field = string(result.b)
			clear(result.b)
			fmt.Fprintln(output)
		case <-ctx.Done():
			return portal.Credentials{}, ctx.Err()
		}
	}
	return c, nil
}

func daemonEnrollment(ctx context.Context, origin string, submit func(context.Context, string) error) error {
	if daemonAddr != "unix:///var/run/netbird.sock" && daemonAddr != "unix:///run/netbird.sock" && daemonAddr != "npipe://netbird" {
		return errors.New("native enrollment requires the protected system daemon socket or pipe")
	}
	return portal.Interactive(ctx, origin, terminalPrompt, submit)
}
