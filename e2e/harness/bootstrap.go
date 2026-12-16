// bootstrap.go | e2e/harness | rev 1.0.0

//go:build e2e && linux

package harness

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/bitwisexornot/netbranch/shared/management/client/rest"
)

func protectedFixture(name string, limit int64) (string, error) {
	const directory = "/run/netbranch-e2e"
	dir, err := os.Lstat(directory)
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 || dir.Sys().(*syscall.Stat_t).Uid != 0 {
		return "", errors.New("expected protected root-owned QEMU fixture directory")
	}
	f, err := os.OpenFile(directory+"/"+name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return "", errors.New("invalid ownership or permissions on protected QEMU fixture")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return "", errors.New("invalid protected QEMU fixture")
	}
	return string(data), nil
}

func fixtureClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: combinedAlias}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Bootstrap checks an externally provisioned administrator. It never creates an account.
func (c *Combined) Bootstrap(ctx context.Context) error {
	if !strings.HasPrefix(c.BaseURL, "https://") {
		return errors.New("QEMU management fixture requires TLS")
	}
	raw, err := protectedFixture("dashboard.jwt", 32<<10)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(raw)
	if strings.Count(token, ".") != 2 || strings.ContainsAny(token, " \r\n\t") {
		return errors.New("expected compact Dashboard bearer")
	}
	client := rest.NewWithOptions(rest.WithManagementURL(c.BaseURL), rest.WithBearerToken(token), rest.WithHttpClient(fixtureClient()))
	current, err := client.Users.Current(ctx)
	if err != nil || current == nil || (current.Role != "admin" && current.Role != "owner") {
		return errors.New("QEMU Dashboard administrator admission failed")
	}
	c.api = client
	return nil
}

// API returns the authenticated client after a successful Bootstrap.
func (c *Combined) API() *rest.Client { return c.api }
