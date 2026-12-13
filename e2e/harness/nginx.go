// nginx.go|e2e/harness/nginx.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build e2e && linux

package harness

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type nginxFixture struct {
	process *nativeProcess
	ns      *namespace
	dir     string
}

func startNginx(ctx context.Context, c *Combined, dir, config string, ports ...string) (*nginxFixture, error) {
	var err error
	f := &nginxFixture{dir: dir}
	ok := false
	defer func() {
		if !ok {
			_ = f.Terminate(context.Background())
		}
	}()
	staged, err := stage(ctx)
	if err != nil {
		return nil, err
	}
	binary, err := executable("nginx", staged.Nginx)
	if err != nil {
		return nil, err
	}
	f.ns, err = c.network.newPeer(ctx)
	if err != nil {
		return nil, err
	}
	file := filepath.Join(dir, "nginx.conf")
	http := "http {\n"
	for _, name := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		http += "  " + name + "_temp_path " + filepath.Join(dir, name) + ";\n"
	}
	if !strings.Contains(config, "access_log ") {
		http += "  access_log off;\n"
	}
	config = "error_log stderr;\n" + strings.NewReplacer(
		"/tmp/nginx.pid", filepath.Join(dir, "nginx.pid"),
		"/tmp/e2e-access.log", filepath.Join(dir, "access.log"),
		"/certs/", dir+"/",
		"http {", http,
	).Replace(config)
	if err := os.WriteFile(file, []byte(config), 0600); err != nil {
		return nil, err
	}
	f.process, err = launch(dir, f.ns.command(binary, "-e", "stderr", "-p", dir+"/", "-c", file, "-g", "daemon off;"), nil)
	if err != nil {
		return nil, err
	}
	ready, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err = f.process.ready(ready, "native HTTP fixture", func(ctx context.Context) bool {
		dialer := net.Dialer{Timeout: time.Second}
		for _, port := range ports {
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(f.ns.ip, port))
			if err != nil {
				return false
			}
			_ = conn.Close()
		}
		return true
	})
	if err != nil {
		diagnostic := strings.TrimSpace(f.process.logs())
		if len(diagnostic) > 1024 {
			diagnostic = diagnostic[:1024]
		}
		return nil, fmt.Errorf("%w: %s", err, diagnostic)
	}
	ok = true
	return f, nil
}

func (f *nginxFixture) Logs(_ context.Context) string { return f.process.logs() }

func (f *nginxFixture) Terminate(ctx context.Context) error {
	return errors.Join(f.process.close(ctx), f.ns.close(ctx), os.RemoveAll(f.dir))
}
