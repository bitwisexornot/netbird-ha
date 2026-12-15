// terminal_linux_test.go|client/internal/portal/terminal_linux_test.go|rev 2.0.0
//go:build linux && !android

package portal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestReadHiddenCancellation(t *testing.T) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err = unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	fd := int(slave.Fd())
	state := func() uint32 {
		term, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		return term.Lflag
	}
	before := state()
	if before&unix.ECHO == 0 {
		t.Fatal("PTY starts without echo")
	}
	for _, cancelEarly := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		done := make(chan error, 1)
		go func() {
			b, err := ReadHidden(ctx, slave)
			if err == nil && string(b) != "001234" {
				err = ErrInvalid
			}
			done <- err
		}()
		for state()&unix.ECHO != 0 && ctx.Err() == nil {
			time.Sleep(5 * time.Millisecond)
		}
		if ctx.Err() != nil {
			cancel()
			t.Fatal("prompt did not hide echo")
		}
		if cancelEarly {
			_, err = m.WriteString("partial")
			cancel()
		} else {
			_, err = m.WriteString("001234\n")
		}
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		err = <-done
		cancel()
		if (cancelEarly && !errors.Is(err, context.Canceled)) || (!cancelEarly && err != nil) {
			t.Fatal(err)
		}
		if state() != before {
			t.Fatal("terminal state left altered")
		}
	}
}
