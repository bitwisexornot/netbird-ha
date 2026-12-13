// shared/legacyha/guard_test.go | rev 1.0.0
// Copyright 2024-2027 Brian Verre, All Rights Reserved.

package legacyha

import (
	"bytes"
	"errors"
	"testing"
)

func TestRequireDisabled(t *testing.T) {
	testCases := []struct {
		name, env string
		requested bool
		wantErr   string
	}{
		{name: "unset"},
		{name: "disabled", env: "false"},
		{name: "config activation", requested: true, wantErr: ErrUnavailable.Error()},
		{name: "environment activation", env: "true", wantErr: ErrUnavailable.Error()},
		{name: "explicit configuration overrides disabled environment", env: "false", requested: true, wantErr: ErrUnavailable.Error()},
		{name: "invalid value", env: "synthetic-marker", wantErr: "invalid NB_HA_ENABLED: expected a boolean"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(activationEnv, tc.env)
			err := RequireDisabled(tc.requested)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("got %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestCheckCombinedYAML(t *testing.T) {
	for _, input := range []string{
		"ha: {enabled: true}",
		"signal: {ha: {enabled: true}}",
		"management: {ha: {enabled: true}}",
		"server: {ha: {enabled: true}}",
		"server: {signal: {ha: {enabled: true}}}",
		"server: {management: {ha: {enabled: true}}}",
	} {
		if _, err := CheckCombinedYAML([]byte(input)); !errors.Is(err, ErrUnavailable) {
			t.Errorf("got %v for %q, want %v", err, input, ErrUnavailable)
		}
	}

	input := []byte("server: {agentNetwork: {enabled: true}, ha: {enabled: false}}\n")
	actual, err := CheckCombinedYAML(input)
	if err != nil || !bytes.Equal(actual, input) {
		t.Fatalf("ordinary configuration changed: data %q, error %v", actual, err)
	}
}
