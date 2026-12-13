// setup_qemu_test.go|idp/dex/setup_qemu_test.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage07_postgres && linux

package dex

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/netbirdio/dex/storage"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/netbirdio/netbird/management/server/testutil"
)

func TestHAOwnerBootstrapOnPostgres(t *testing.T) {
	marker, err := os.Lstat("/run/netbird-ha-qemu-stage01")
	require.NoError(t, err)
	require.True(t, marker.Mode().IsRegular() && marker.Mode().Perm()&022 == 0 &&
		marker.Sys().(*syscall.Stat_t).Uid == 0 && os.Geteuid() == 0)
	ctx, cancel := context.WithTimeout(t.Context(), 55*time.Second)
	defer cancel()
	virt, err := exec.CommandContext(ctx, "systemd-detect-virt", "--vm").Output()
	require.NoError(t, err)
	require.Contains(t, []string{"qemu", "kvm"}, strings.TrimSpace(string(virt)))
	fixture := testutil.Fixtures(t)
	require.True(t, fixture.Required, "native storage fixture is required")
	pg, err := pgx.ParseConfig(fixture.PostgresDSN)
	if err != nil || pg.Host != "127.0.0.1" {
		t.Fatal("expected a disposable PostgreSQL database on guest loopback")
	}
	dsn, cleanup, err := testutil.NewPostgresFixtureDatabase(ctx, fixture.PostgresDSN)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup()) })

	initialPassword, replacementPassword := uuid.NewString(), uuid.NewString()
	ownerHash, err := bcrypt.GenerateFromPassword([]byte(initialPassword), bcrypt.MinCost)
	require.NoError(t, err)
	owner := Password(storage.Password{
		Email: "owner@example.test", Username: "Fixture owner", UserID: uuid.NewString(), Hash: ownerHash,
	})
	cfg := &YAMLConfig{
		Issuer:           "http://127.0.0.1:5556/oauth2",
		Storage:          Storage{Type: "postgres", Config: map[string]any{"dsn": dsn}},
		EnablePasswordDB: true,
		StaticPasswords:  []Password{owner},
	}

	accountCount := int64(1)
	countAccounts := func(context.Context) (int64, error) { return accountCount, nil }
	open := func() *Provider {
		provider, err := NewPostgresHAProviderFromYAML(ctx, cfg, countAccounts)
		if err != nil {
			t.Fatal("could not start the HA Dex provider on the disposable PostgreSQL database")
		}
		t.Cleanup(func() { _ = provider.Stop(context.Background()) })
		return provider
	}

	provider := open()
	users, err := provider.ListUsers(ctx)
	require.NoError(t, err)
	require.Empty(t, users, "existing Management account must prevent owner bootstrap")
	require.NoError(t, provider.Stop(ctx))

	accountCount = 0
	provider = open()
	ownerID := EncodeDexUserID(owner.UserID, LocalConnectorID)
	require.NoError(t, provider.UpdateUserPassword(ctx, ownerID, initialPassword, replacementPassword))
	require.NoError(t, provider.Stop(ctx))

	provider = open()
	user, err := provider.GetUserByID(ctx, ownerID)
	require.NoError(t, err)
	require.NoError(t, bcrypt.CompareHashAndPassword(user.Hash, []byte(replacementPassword)))
	require.Error(t, bcrypt.CompareHashAndPassword(user.Hash, []byte(initialPassword)))
	require.NoError(t, provider.Stop(ctx))

	cfg.StaticPasswords[0].Email = "other@example.test"
	cfg.StaticPasswords[0].UserID = uuid.NewString()
	provider = open()
	users, err = provider.ListUsers(ctx)
	require.NoError(t, err)
	require.Len(t, users, 1, "a differently configured replica must keep the one committed identity")
	require.Equal(t, owner.UserID, users[0].UserID)
	require.NoError(t, bcrypt.CompareHashAndPassword(users[0].Hash, []byte(replacementPassword)))
}
