// input_linux.go | client/internal/portal/input_linux.go | rev 2.0.0
//go:build linux && !android

package portal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"os/exec"
)

// Desktop uses the operating system's protected input dialog, with no secrets
// in process arguments, shell interpolation, webview state or binding logs.
func Desktop(ctx context.Context, origin, subject string) (Credentials, error) {
	var c Credentials
	if !protected("/usr/bin/zenity") {
		return c, errors.New("install the trusted system zenity package or use netbranch login from a terminal")
	}
	for i, field := range []*string{&c.Username, &c.Password, &c.TOTP} {
		text := fmt.Sprintf("%s\nAccount %s\n%s", origin, subject, []string{"Username", "Password", "Current unused one-time code (required)"}[i])
		args := []string{"--entry", "--title=NetBranch sign-in", "--text=" + html.EscapeString(text)}
		if i > 0 {
			args = append(args, "--hide-text")
		}
		b, err := exec.CommandContext(ctx, "/usr/bin/zenity", args...).Output()
		if err != nil {
			clear(b)
			return Credentials{}, errors.New("secure dialog canceled or unavailable")
		}
		*field = string(bytes.TrimSuffix(b, []byte{'\n'}))
		clear(b)
	}
	return c, nil
}
