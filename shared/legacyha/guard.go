// shared/legacyha/guard.go | rev 1.0.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

// Package legacyha detects requests for the legacy fork's HA overlay while it is being ported.
package legacyha

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const activationEnv = "NB_HA_ENABLED"

var ErrUnavailable = errors.New("legacy NetBird HA was requested, but this parity build only supports single-node operation")

// Selection decodes the legacy HA switch without loading its secrets or runtime settings.
type Selection struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
}

// RequireDisabled rejects either an explicit activation or one inherited from the legacy environment.
func RequireDisabled(enabled bool) error {
	if value := strings.TrimSpace(os.Getenv(activationEnv)); value != "" {
		envEnabled, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("invalid NB_HA_ENABLED: expected a boolean")
		}
		enabled = enabled || envEnabled
	}
	if enabled {
		return ErrUnavailable
	}
	return nil
}

// CheckCombinedYAML accepts the donor file unchanged once its legacy selectors are checked.
func CheckCombinedYAML(data []byte) ([]byte, error) {
	type component struct {
		HA Selection `yaml:"ha"`
	}
	var selection struct {
		HA         Selection `yaml:"ha"`
		Signal     component `yaml:"signal"`
		Management component `yaml:"management"`
		Server     struct {
			HA         Selection `yaml:"ha"`
			Signal     component `yaml:"signal"`
			Management component `yaml:"management"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &selection); err != nil {
		return nil, err
	}
	if selection.HA.Enabled || selection.Signal.HA.Enabled || selection.Management.HA.Enabled ||
		selection.Server.HA.Enabled || selection.Server.Signal.HA.Enabled || selection.Server.Management.HA.Enabled {
		return nil, ErrUnavailable
	}
	return data, nil
}
