// config.go|shared/distributed/config.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package distributed

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	DefaultLeaseTTL = 15 * time.Second
	DefaultTimeout  = 2 * time.Second

	maxConfigBytes      = 16 * 1024
	maxCredentialBytes  = 4 * 1024
	maxCertificateBytes = 1024 * 1024
)

// Config identifies a Signal HA deployment and references its protected inputs.
// Signal enables HA by explicitly selecting a configuration file.
type Config struct {
	RedisAddress      string        `yaml:"redisAddress"`
	RedisUsername     string        `yaml:"redisUsername"`
	RedisPasswordFile string        `yaml:"redisPasswordFile"`
	TLS               bool          `yaml:"tls"`
	TLSCAFile         string        `yaml:"tlsCAFile"`
	TLSServerName     string        `yaml:"tlsServerName"`
	TLSCertFile       string        `yaml:"tlsCertFile"`
	TLSKeyFile        string        `yaml:"tlsKeyFile"`
	Namespace         string        `yaml:"namespace"`
	InstanceID        string        `yaml:"instanceID"`
	LeaseTTL          time.Duration `yaml:"leaseTTL"`
	Timeout           time.Duration `yaml:"timeout"`
	SigningKeyFile    string        `yaml:"signingKeyFile"`
}

// ReadPrivateFile reads a protected input using the same file policy as the
// Signal HA configuration and credentials.
func ReadPrivateFile(path string, maxBytes int64) ([]byte, error) {
	return readHAFile(path, true, maxBytes)
}

// LoadConfig reads and validates a private, single-document HA YAML file. It
// also checks each referenced input. Errors omit file contents.
func LoadConfig(path string) (Config, error) {
	raw, err := readHAFile(path, true, maxConfigBytes)
	if err != nil {
		return Config{}, fmt.Errorf("Signal HA configuration: %w", err)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, errors.New("invalid Signal HA YAML or unknown setting")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return Config{}, errors.New("Signal HA configuration requires one YAML document")
	}
	cfg = cfg.withDefaults()
	if _, err := cfg.connectionSettings(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) withDefaults() Config {
	if c.LeaseTTL == 0 {
		c.LeaseTTL = DefaultLeaseTTL
	}
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	return c
}

type connectionSettings struct {
	password   string
	tls        *tls.Config
	signingKey []byte
}

func (c Config) connectionSettings() (connectionSettings, error) {
	host, port, err := net.SplitHostPort(c.RedisAddress)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	switch {
	case err != nil || portErr != nil || portNumber == 0 || !validHost(host):
		return connectionSettings{}, errors.New("redisAddress must be a Redis host and TCP port")
	case !validComponent(c.Namespace, 128):
		return connectionSettings{}, errors.New("namespace must be a nonempty identifier of at most 128 bytes")
	case c.InstanceID != "" && !validComponent(c.InstanceID, 128):
		return connectionSettings{}, errors.New("instanceID must be an identifier of at most 128 bytes")
	case c.LeaseTTL < 3*time.Second || c.LeaseTTL > 5*time.Minute:
		return connectionSettings{}, errors.New("leaseTTL must be between 3s and 5m")
	case c.Timeout < 50*time.Millisecond || c.Timeout > 10*time.Second || c.Timeout > c.LeaseTTL/3:
		return connectionSettings{}, errors.New("timeout must be between 50ms and 10s and at most one third of leaseTTL")
	case c.RedisUsername != "" && (!validComponent(c.RedisUsername, 128) || c.RedisPasswordFile == ""):
		return connectionSettings{}, errors.New("redisUsername requires a valid ACL name and redisPasswordFile")
	}
	tlsConfig, err := c.redisTLS(host)
	if err != nil {
		return connectionSettings{}, err
	}
	password := ""
	if c.RedisPasswordFile != "" {
		raw, err := readHAFile(c.RedisPasswordFile, true, maxCredentialBytes)
		if err != nil {
			return connectionSettings{}, fmt.Errorf("redisPasswordFile: %w", err)
		}
		password = string(singleLine(raw))
		if password == "" || strings.ContainsAny(password, "\x00\r\n") {
			return connectionSettings{}, errors.New("redisPasswordFile must contain one nonempty line")
		}
	}
	signingKey, err := loadSigningKey(c.SigningKeyFile)
	if err != nil {
		return connectionSettings{}, err
	}
	return connectionSettings{password: password, tls: tlsConfig, signingKey: signingKey}, nil
}

func (c Config) redisTLS(host string) (*tls.Config, error) {
	if !c.TLS {
		if c.TLSCAFile != "" || c.TLSServerName != "" || c.TLSCertFile != "" || c.TLSKeyFile != "" {
			return nil, errors.New("Redis TLS file and server-name settings require tls to be enabled")
		}
		return nil, nil
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return nil, errors.New("tlsCertFile and tlsKeyFile must be supplied together")
	}

	name := host
	if c.TLSServerName != "" {
		if !validHost(c.TLSServerName) {
			return nil, errors.New("tlsServerName must be a valid DNS name or IP address")
		}
		name = c.TLSServerName
	}
	result := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name}
	if c.TLSCAFile != "" {
		raw, err := readHAFile(c.TLSCAFile, false, maxCertificateBytes)
		if err != nil {
			return nil, fmt.Errorf("tlsCAFile: %w", err)
		}
		result.RootCAs = x509.NewCertPool()
		if !result.RootCAs.AppendCertsFromPEM(raw) {
			return nil, errors.New("tlsCAFile must contain a PEM certificate")
		}
	}
	if c.TLSCertFile != "" {
		cert, err := readHAFile(c.TLSCertFile, false, maxCertificateBytes)
		if err != nil {
			return nil, fmt.Errorf("tlsCertFile: %w", err)
		}
		key, err := readHAFile(c.TLSKeyFile, true, maxCertificateBytes)
		if err != nil {
			return nil, fmt.Errorf("tlsKeyFile: %w", err)
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return nil, errors.New("Redis TLS client certificate or private key is invalid")
		}
		result.Certificates = []tls.Certificate{pair}
	}
	return result, nil
}

func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
				(character >= '0' && character <= '9') || character == '-') {
				return false
			}
		}
	}
	return true
}

func validComponent(value string, maxBytes int) bool {
	return value != "" && len(value) <= maxBytes && utf8.ValidString(value) &&
		strings.IndexFunc(value, func(r rune) bool {
			return unicode.IsControl(r) || unicode.IsSpace(r)
		}) < 0
}

func singleLine(raw []byte) []byte {
	if bytes.HasSuffix(raw, []byte("\n")) {
		return bytes.TrimSuffix(raw[:len(raw)-1], []byte("\r"))
	}
	return raw
}

func loadSigningKey(path string) ([]byte, error) {
	size := 32
	raw, err := readHAFile(path, true, int64(hex.EncodedLen(size)+2))
	if err != nil {
		return nil, fmt.Errorf("signingKeyFile: %w", err)
	}
	key := make([]byte, size)
	raw = singleLine(raw)
	if len(raw) != hex.EncodedLen(size) {
		return nil, errors.New("signingKeyFile must contain 64 hexadecimal characters")
	}
	if _, err := hex.Decode(key, raw); err != nil {
		return nil, errors.New("signingKeyFile must contain 64 hexadecimal characters")
	}
	if bytes.Equal(key, make([]byte, size)) {
		return nil, errors.New("signingKeyFile must contain a nonzero key")
	}
	return key, nil
}
