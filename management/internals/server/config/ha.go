// ha.go|management/internals/server/config/ha.go|rev 0.85.1
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/netbirdio/netbird/shared/distributed"
	"gopkg.in/yaml.v3"
)

const managementHAInputLimit = 16 * 1024

var managementClusterID = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,63}$")

// ManagementHA separates the persisted Management authority, activity database,
// optional network-map read paths, and shared ephemeral Redis state. The DSNs
// and Redis URL are referenced by protected files.
type ManagementHA struct {
	ClusterID                string   `yaml:"clusterID"`
	PostgresDSNFile          string   `yaml:"postgresDSNFile"`
	EventPostgresDSNFile     string   `yaml:"eventPostgresDSNFile"`
	AccessLogPostgresDSNFile string   `yaml:"accessLogPostgresDSNFile"`
	RedisURLFile             string   `yaml:"redisURLFile"`
	NetworkMapPrimaryDSNFile string   `yaml:"networkMapPrimaryDSNFile"`
	NetworkMapReplicaDSNFile string   `yaml:"networkMapReplicaDSNFile"`
	MCPEnabled               bool     `yaml:"mcpEnabled"`
	MCPTools                 []string `yaml:"mcpTools"`
}

// LoadManagementHA parses one strict YAML document without expanding variables.
func LoadManagementHA(path string) (ManagementHA, error) {
	raw, err := distributed.ReadPrivateFile(path, managementHAInputLimit)
	if err != nil {
		return ManagementHA{}, fmt.Errorf("Management HA configuration: %w", err)
	}

	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	var cfg ManagementHA
	if err := decoder.Decode(&cfg); err != nil {
		return ManagementHA{}, errors.New("invalid Management HA YAML or unknown setting")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return ManagementHA{}, errors.New("Management HA configuration requires one YAML document")
	}
	switch {
	case !managementClusterID.MatchString(cfg.ClusterID):
		return ManagementHA{}, errors.New("clusterID must be a lowercase identifier of at most 64 characters")
	case cfg.PostgresDSNFile == "":
		return ManagementHA{}, errors.New("postgresDSNFile is required for Management HA")
	case cfg.EventPostgresDSNFile == "":
		return ManagementHA{}, errors.New("eventPostgresDSNFile is required for Management HA")
	case cfg.RedisURLFile == "":
		return ManagementHA{}, errors.New("redisURLFile is required for Management HA")
	}
	return cfg, nil
}

// ReadManagementHASecret reads a referenced DSN or URL and omits its value
// from diagnostics. An empty path denotes an unconfigured optional resource.
func ReadManagementHASecret(setting, path string) (string, error) {
	if path == "" {
		return "", nil
	}
	raw, err := distributed.ReadPrivateFile(path, managementHAInputLimit)
	if err != nil {
		return "", fmt.Errorf("%s: %w", setting, err)
	}
	value := strings.TrimSpace(string(raw))
	if value == "" || strings.ContainsAny(value, "\x00\r\n") {
		return "", fmt.Errorf("%s must contain one nonempty line", setting)
	}
	return value, nil
}
