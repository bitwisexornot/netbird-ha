// main.go|tests/integration/guest/stage07proxy/main.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build linux

// The Stage 07 guest probe checks the legacy MappingUpdate wire contract.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/netbirdio/netbird/shared/management/proto"
)

const guestMarker = "/run/netbird-ha-qemu-stage01"

var proxyToken = regexp.MustCompile(`^nbx_[A-Za-z0-9]{36}$`)

func requireQEMU(ctx context.Context) error {
	info, err := os.Lstat(guestMarker)
	if err != nil {
		return errors.New("QEMU guest marker unavailable")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || os.Geteuid() != 0 {
		return errors.New("untrusted QEMU guest marker or guest user")
	}
	kind, err := exec.CommandContext(ctx, "systemd-detect-virt", "--vm").Output()
	if err != nil {
		return errors.New("QEMU virtualization check failed")
	}
	if mode := strings.TrimSpace(string(kind)); mode != "qemu" && mode != "kvm" {
		return errors.New("Stage 07 probe requires a QEMU guest")
	}
	return nil
}

func run(args []string, secret io.Reader) error {
	if len(args) != 1 {
		return errors.New("expected one private Management loopback address and port")
	}
	target, err := netip.ParseAddrPort(args[0])
	if err != nil || !target.Addr().IsLoopback() || target.Port() == 0 {
		return errors.New("probe target must be a loopback address and a nonzero port")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := requireQEMU(ctx); err != nil {
		return err
	}
	input, err := io.ReadAll(io.LimitReader(secret, 65))
	if err != nil || len(input) == 65 {
		return errors.New("could not read the protected fixture proxy token")
	}
	token := strings.TrimSpace(string(input))
	if !proxyToken.MatchString(token) {
		return errors.New("invalid format for the issued fixture proxy token")
	}

	conn, err := grpc.NewClient("passthrough:///"+target.String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("open Management gRPC connection: %s", status.Code(err))
	}
	defer func() { _ = conn.Close() }()

	client := proto.NewProxyServiceClient(conn)
	authorized := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	stream, err := client.GetMappingUpdate(authorized, &proto.GetMappingUpdateRequest{
		ProxyId: "stage07-upgrade-proxy", Address: "stage07-proxy.example.test", Version: "0.85.1",
		StartedAt: timestamppb.Now(),
	})
	if err != nil {
		return fmt.Errorf("open authorized mapping stream: %s", status.Code(err))
	}
	for range 32 {
		frame, err := stream.Recv()
		if err != nil {
			return fmt.Errorf("receive authorized mapping snapshot: %s", status.Code(err))
		}
		if frame.GetInitialSyncComplete() {
			return nil
		}
	}
	return errors.New("proxy mapping snapshot exceeded the disposable fixture limit")
}

func main() {
	if err := run(os.Args[1:], os.Stdin); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := fmt.Fprintln(os.Stdout, "authorized legacy mapping snapshot complete"); err != nil {
		os.Exit(1)
	}
}
