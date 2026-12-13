// native.go|e2e/harness/native.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build e2e && linux

package harness

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

type artifacts struct {
	Combined string `json:"combined"`
	Proxy    string `json:"proxy"`
	Client   string `json:"client"`
	NBLink   string `json:"nblink"`
	Nginx    string `json:"nginx"`
}

func stage(ctx context.Context) (artifacts, error) {
	var result artifacts
	if os.Geteuid() != 0 {
		return result, fmt.Errorf("E2E requires root inside a disposable QEMU guest")
	}
	info, err := os.Lstat("/run/netbird-ha-qemu-stage01")
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return result, fmt.Errorf("E2E requires the QEMU harness marker")
	}
	virt, err := exec.CommandContext(ctx, "systemd-detect-virt", "--vm").Output()
	if err != nil || (strings.TrimSpace(string(virt)) != "qemu" && strings.TrimSpace(string(virt)) != "kvm") {
		return result, fmt.Errorf("E2E requires a full-system QEMU or KVM guest")
	}
	f, err := os.Open("e2e-artifacts.json")
	if err != nil {
		return result, fmt.Errorf("open staged E2E artifact configuration: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&result); err != nil {
		return result, fmt.Errorf("parse E2E artifact configuration: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return result, fmt.Errorf("unexpected data after E2E artifact configuration")
	}
	return result, nil
}

func executable(name, file string) (string, error) {
	if file == "" || !filepath.IsLocal(file) {
		return "", fmt.Errorf("missing or invalid staged %s artifact path", name)
	}
	root, err := os.Getwd()
	if err != nil {
		return "", err
	}
	path, err := filepath.EvalSymlinks(filepath.Join(root, file))
	if err != nil {
		return "", fmt.Errorf("staged %s: %w", name, err)
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("staged %s escaped the guest artifact tree", name)
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0111 == 0 {
		return "", fmt.Errorf("staged %s must be executable", name)
	}
	return path, nil
}

type nativeProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
	log  string
}

func launch(dir string, args []string, env map[string]string) (*nativeProcess, error) {
	log, err := os.CreateTemp(dir, "process-*.log")
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Env = processEnvironment(env)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = log.Close()
		return nil, err
	}
	p := &nativeProcess{cmd: cmd, done: make(chan struct{}), log: log.Name()}
	go func() {
		_ = cmd.Wait()
		_ = log.Close()
		close(p.done)
	}()
	return p, nil
}

// Some donor executables only expose these parameters through subprocess
// environment. Start from a fixed local baseline, without CI/provider values.
func processEnvironment(values map[string]string) []string {
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=/tmp"}
	for key, val := range values {
		env = append(env, key+"="+val)
	}
	return env
}

func (p *nativeProcess) stop(ctx context.Context, grace time.Duration) (int, error) {
	if p == nil {
		return 0, nil
	}
	select {
	case <-p.done:
		return p.cmd.ProcessState.ExitCode(), nil
	default:
	}
	if err := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return 0, err
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	var stopErr error
	select {
	case <-p.done:
		return p.cmd.ProcessState.ExitCode(), nil
	case <-ctx.Done():
		stopErr = ctx.Err()
	case <-timer.C:
	}
	if err := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return -1, errors.Join(stopErr, err)
	}
	timer.Reset(2 * time.Second)
	select {
	case <-p.done:
		return p.cmd.ProcessState.ExitCode(), stopErr
	case <-timer.C:
		return -1, errors.Join(stopErr, fmt.Errorf("guest process did not exit after SIGKILL"))
	}
}

func (p *nativeProcess) close(ctx context.Context) error {
	_, err := p.stop(ctx, 5*time.Second)
	return err
}

func (p *nativeProcess) logs() string {
	if p == nil {
		return ""
	}
	f, err := os.Open(p.log)
	if err != nil {
		return ""
	}
	defer f.Close()
	out, _ := io.ReadAll(io.LimitReader(f, 4<<20))
	return string(out)
}

func (p *nativeProcess) ready(ctx context.Context, name string, probe func(context.Context) bool) error {
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-p.done:
			return fmt.Errorf("%s stopped during startup with exit code %d", name, p.cmd.ProcessState.ExitCode())
		default:
		}
		if probe(ctx) {
			return nil
		}
		select {
		case <-p.done:
			return fmt.Errorf("%s stopped during startup with exit code %d", name, p.cmd.ProcessState.ExitCode())
		case <-ctx.Done():
			return fmt.Errorf("wait for %s: %w", name, ctx.Err())
		case <-ticker.C:
		}
	}
}

func execOutput(ctx context.Context, args []string, env map[string]string) (int, string, error) {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = processEnvironment(env)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return 0, string(out), ctx.Err()
	}
	var status *exec.ExitError
	if errors.As(err, &status) {
		return status.ExitCode(), string(out), nil
	}
	return 0, string(out), err
}

func ipCommand(ctx context.Context, args ...string) error {
	code, out, err := execOutput(ctx, append([]string{"ip"}, args...), nil)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("ip %v exited %d: %s", args, code, strings.TrimSpace(out))
	}
	return nil
}

type fabric struct {
	bridge string
	prefix string
	peer   atomic.Int32
}

func newFabric(ctx context.Context) (*fabric, error) {
	var entropy [5]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return nil, err
	}
	f := &fabric{bridge: "nb" + hex.EncodeToString(entropy[:]), prefix: fmt.Sprintf("10.%d.%d", 16+entropy[0]%224, entropy[1])}
	if err := ipCommand(ctx, "link", "add", f.bridge, "type", "bridge"); err != nil {
		return nil, err
	}
	for _, args := range [][]string{
		{"addr", "add", f.address() + "/24", "dev", f.bridge},
		{"link", "set", f.bridge, "up"},
	} {
		if err := ipCommand(ctx, args...); err != nil {
			_ = f.close(context.Background())
			return nil, err
		}
	}
	return f, nil
}

func (f *fabric) address() string { return f.prefix + ".1" }

func (f *fabric) close(ctx context.Context) error {
	if f == nil {
		return nil
	}
	return ipCommand(ctx, "link", "delete", f.bridge)
}

type namespace struct {
	name string
	ip   string
}

func (f *fabric) newPeer(ctx context.Context) (*namespace, error) {
	index := f.peer.Add(1) + 1
	if index > 254 {
		return nil, fmt.Errorf("guest lab subnet is full")
	}
	ns := &namespace{name: fmt.Sprintf("%s-%d", f.bridge, index), ip: fmt.Sprintf("%s.%d", f.prefix, index)}
	if err := ipCommand(ctx, "netns", "add", ns.name); err != nil {
		return nil, err
	}
	complete := false
	defer func() {
		if !complete {
			_ = ns.close(context.Background())
		}
	}()
	confDir := filepath.Join("/etc/netns", ns.name)
	if err := os.MkdirAll(confDir, 0700); err != nil {
		return nil, err
	}
	hosts := filepath.Join(confDir, "hosts")
	if err := os.WriteFile(hosts,
		[]byte("127.0.0.1 localhost\n"+f.prefix+".2 "+combinedAlias+"\n"), 0644); err != nil {
		return nil, err
	}
	// ip netns exec bind-mounts these public fixture aliases over /etc/hosts.
	// Keep them readable after nblink drops privileges, even with a strict umask.
	if err := os.Chmod(hosts, 0644); err != nil {
		return nil, err
	}
	veth := fmt.Sprintf("%.10s%02x", f.bridge, index)
	for _, args := range [][]string{
		{"link", "add", veth, "type", "veth", "peer", "name", "eth0", "netns", ns.name},
		{"link", "set", veth, "master", f.bridge},
		{"link", "set", veth, "up"},
		{"-n", ns.name, "link", "set", "lo", "up"},
		{"-n", ns.name, "addr", "add", ns.ip + "/24", "dev", "eth0"},
		{"-n", ns.name, "link", "set", "eth0", "up"},
	} {
		if err := ipCommand(ctx, args...); err != nil {
			return nil, err
		}
	}
	complete = true
	return ns, nil
}

func (n *namespace) command(args ...string) []string {
	return append([]string{"ip", "netns", "exec", n.name}, args...)
}

func (n *namespace) close(ctx context.Context) error {
	if n == nil {
		return nil
	}
	return errors.Join(ipCommand(ctx, "netns", "delete", n.name), os.RemoveAll(filepath.Join("/etc/netns", n.name)))
}

func isOK(ctx context.Context, target string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	client := http.Client{Timeout: time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
