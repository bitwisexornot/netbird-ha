// postgres_tls_test.go|idp/dex/postgres_tls_test.go|rev 0.85.1

package dex

import (
	"context"
	"flag"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var postgresSetupDSNFile = flag.String("dex-postgres-setup-dsn-file", "", "protected QEMU fixture DSN for the live owner-registration connection test")

func TestPostgresTLSDSN(t *testing.T) {
	const (
		hostname = "database.service.test"
		caPath   = "/etc/netbird/CA bundle.pem"
		certPath = "/etc/netbird/client+cert.pem"
		keyPath  = "/etc/netbird/client key.pem"
	)
	cases := []struct {
		name      string
		dsn       string
		host      string
		port      uint16
		mode      string
		setupMode string
		ca        string
		cert      string
		key       string
	}{
		{
			name:      "URI with private CA and client files",
			dsn:       "postgresql://identity:fixture@" + hostname + ":6432/identity?sslmode=verify-full&sslrootcert=%2Fetc%2Fnetbird%2FCA%20bundle.pem&sslcert=%2Fetc%2Fnetbird%2Fclient%2Bcert.pem&sslkey=%2Fetc%2Fnetbird%2Fclient%20key.pem",
			host:      hostname,
			port:      6432,
			mode:      "verify-full",
			setupMode: "verify-full",
			ca:        caPath,
			cert:      certPath,
			key:       keyPath,
		},
		{
			name:      "keyword DSN with private CA and client files",
			dsn:       "host=" + hostname + " port=6432 dbname=identity user=identity password=fixture sslmode=verify-full sslrootcert='" + caPath + "' sslcert='" + certPath + "' sslkey='" + keyPath + "'",
			host:      hostname,
			port:      6432,
			mode:      "verify-full",
			setupMode: "verify-full",
			ca:        caPath,
			cert:      certPath,
			key:       keyPath,
		},
		{
			name:      "default mode with private CA",
			dsn:       "host=" + hostname + " dbname=identity user=identity sslrootcert='" + caPath + "'",
			host:      hostname,
			port:      5432,
			setupMode: "verify-full",
			ca:        caPath,
		},
		{
			name:      "local explicitly disabled TLS",
			dsn:       "postgres://identity:fixture@127.0.0.1/identity?sslmode=disable",
			host:      "127.0.0.1",
			port:      5432,
			mode:      "disable",
			setupMode: "disable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			storage, err := parsePostgresDSN(tc.dsn)
			require.NoError(t, err)
			require.Equal(t, tc.host, storage.Host)
			require.Equal(t, tc.port, storage.Port)
			require.Equal(t, "identity", storage.Database)
			require.Equal(t, "identity", storage.User)
			require.Equal(t, tc.mode, storage.SSL.Mode)
			require.Equal(t, tc.ca, storage.SSL.CAFile)
			require.Equal(t, tc.cert, storage.SSL.CertFile)
			require.Equal(t, tc.key, storage.SSL.KeyFile)

			setup, err := setupPostgresDSN(tc.dsn)
			require.NoError(t, err)
			connection, err := url.Parse(setup)
			require.NoError(t, err)
			require.Equal(t, "/identity", connection.Path)
			require.Equal(t, "identity", connection.User.Username())
			options := connection.Query()
			require.Equal(t, tc.host, options.Get("host"))
			require.Equal(t, tc.setupMode, options.Get("sslmode"))
			require.Equal(t, tc.ca, options.Get("sslrootcert"))
			require.Equal(t, tc.cert, options.Get("sslcert"))
			require.Equal(t, tc.key, options.Get("sslkey"))
		})
	}

	if *postgresSetupDSNFile != "" {
		t.Run("live owner registration TLS connection", testSetupPostgresTLS)
	}
}

func testSetupPostgresTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	marker, err := os.Lstat("/run/netbird-ha-qemu-stage01")
	require.NoError(t, err)
	require.True(t, os.Geteuid() == 0 && marker.Mode().IsRegular() && marker.Mode().Perm()&0o022 == 0)
	virt, err := exec.CommandContext(ctx, "systemd-detect-virt", "--vm").Output()
	require.NoError(t, err)
	require.Contains(t, []string{"qemu", "kvm"}, strings.TrimSpace(string(virt)))

	path := *postgresSetupDSNFile
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular() && info.Mode().Perm() == 0o600 && info.Size() <= 16384)
	dsn, err := os.ReadFile(path)
	require.NoError(t, err)
	config := &YAMLConfig{Storage: Storage{
		Type: "postgres", Config: map[string]any{"dsn": strings.TrimSpace(string(dsn))},
	}}
	conn, err := openSetupPostgres(ctx, config)
	require.NoError(t, err)
	defer closeSetupPostgres(conn)

	var enabled bool
	err = conn.QueryRow(ctx, "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").Scan(&enabled)
	require.NoError(t, err)
	require.True(t, enabled, "the owner-registration PostgreSQL connection should use TLS")
}
