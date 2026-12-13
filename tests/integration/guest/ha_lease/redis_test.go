// redis_test.go|tests/integration/guest/ha_lease/redis_test.go|rev 0.1.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

//go:build stage04_ha

package halease

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

const redisHostname = "redis.stage04.test"

type certificate struct {
	file, keyFile string
	info          *x509.Certificate
	key           *ecdsa.PrivateKey
}

func temporaryCertificate(t *testing.T, directory, name string, number int64, authority *certificate,
	usages ...x509.ExtKeyUsage,
) certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	valid := time.Now()
	info := &x509.Certificate{
		SerialNumber: big.NewInt(number),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    valid.Add(-time.Hour), NotAfter: valid.Add(time.Hour),
		BasicConstraintsValid: true, ExtKeyUsage: usages, DNSNames: []string{name},
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	parent, signer := info, key
	if authority == nil {
		info.IsCA = true
		info.KeyUsage |= x509.KeyUsageCertSign
	} else {
		parent, signer = authority.info, authority.key
	}
	der, err := x509.CreateCertificate(rand.Reader, info, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	result := certificate{
		file: filepath.Join(directory, name+".crt"), keyFile: filepath.Join(directory, name+".key"),
		info: info, key: key,
	}
	writePrivate(t, result.file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writePrivate(t, result.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}))
	return result
}

func writePrivate(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func port(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func stagedBinary(t *testing.T, name string) string {
	t.Helper()
	filename, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(filepath.Dir(filename), name)
	info, err := os.Stat(executable)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		t.Fatalf("missing staged %s executable", name)
	}
	return executable
}

type nativeRedis struct {
	bin, path, directory, address string
	ca, client, wrongCA           certificate
	passwordFile, signingFile     string
	admin                         *redis.Client
	process                       *exec.Cmd
	exit                          chan error
}

func newNativeRedis(t *testing.T) *nativeRedis {
	t.Helper()
	dir := t.TempDir()
	r := &nativeRedis{bin: stagedBinary(t, "redis-server"), directory: dir, path: filepath.Join(dir, "redis.conf")}
	redisPort := port(t)
	r.address = net.JoinHostPort("127.0.0.1", strconv.Itoa(redisPort))
	r.ca = temporaryCertificate(t, dir, "test-authority", 1, nil)
	server := temporaryCertificate(t, dir, redisHostname, 2, &r.ca, x509.ExtKeyUsageServerAuth)
	r.client = temporaryCertificate(t, dir, "test-redis-client", 3, &r.ca, x509.ExtKeyUsageClientAuth)
	r.wrongCA = temporaryCertificate(t, dir, "other-authority", 4, nil)
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	passwordText := hex.EncodeToString(password)
	r.passwordFile = filepath.Join(dir, "redis-password")
	writePrivate(t, r.passwordFile, []byte(passwordText+"\n"))
	signing := make([]byte, 32)
	if _, err := rand.Read(signing); err != nil {
		t.Fatal(err)
	}
	r.signingFile = filepath.Join(dir, "signing-key")
	writePrivate(t, r.signingFile, []byte(hex.EncodeToString(signing)+"\n"))
	conf := fmt.Sprintf(`bind 127.0.0.1
port 0
tls-port %d
tls-cert-file %s
tls-key-file %s
tls-ca-cert-file %s
tls-auth-clients yes
requirepass %s
dir %s
save ""
appendonly yes
appendfsync always
daemonize no
protected-mode yes
`, redisPort, server.file, server.keyFile, r.ca.file, passwordText, dir)
	writePrivate(t, r.path, []byte(conf))

	pool := x509.NewCertPool()
	ca, err := os.ReadFile(r.ca.file)
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		t.Fatal("cannot load the fixture CA")
	}
	clientPair, err := tls.LoadX509KeyPair(r.client.file, r.client.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	r.admin = redis.NewClient(&redis.Options{
		Addr: r.address, Password: passwordText, MaxRetries: -1, DialTimeout: 350 * time.Millisecond,
		ReadTimeout: 350 * time.Millisecond, WriteTimeout: 350 * time.Millisecond,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, ServerName: redisHostname,
			RootCAs: pool, Certificates: []tls.Certificate{clientPair},
		},
	})
	t.Cleanup(func() {
		r.stop(t)
		_ = r.admin.Close()
	})
	r.start(t)
	return r
}

func (r *nativeRedis) start(t *testing.T) {
	t.Helper()
	log, err := os.OpenFile(filepath.Join(r.directory, "native-redis.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command(r.bin, r.path)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.process, r.exit = cmd, make(chan error, 1)
	go func() { r.exit <- cmd.Wait() }()

	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-r.exit:
			r.process = nil
			t.Fatalf("native Redis exited during startup: %v", err)
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		err := r.admin.Ping(ctx).Err()
		cancel()
		if err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("native Redis did not answer authenticated TLS PING")
}

func (r *nativeRedis) stop(t *testing.T) {
	t.Helper()
	if r.process == nil {
		return
	}
	process, exit := r.process.Process, r.exit
	r.process = nil
	if err := process.Signal(syscall.SIGTERM); err != nil && err != os.ErrProcessDone {
		t.Errorf("cannot stop native Redis: %v", err)
	}
	select {
	case err := <-exit:
		if err != nil {
			t.Errorf("native Redis stopped with %v", err)
		}
	case <-time.After(8 * time.Second):
		_ = process.Kill()
		<-exit
		t.Error("native Redis shutdown timed out")
	}
}
