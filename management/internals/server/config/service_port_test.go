// service_port_test.go|management/internals/server/config/service_port_test.go|rev 4.0.0
package config

import "testing"

func TestServicePort(t *testing.T) {
	for _, value := range []string{"", ":443", "127.0.0.1:0443", "127.0.0.1:65536", "[::]:443", "0.0.0.0:443", "[::ffff:127.0.0.1]:443", "[fe80::3%eth0]:443", "224.0.0.1:1000", "name.example:443"} {
		if _, err := ServicePort(value); err == nil {
			t.Errorf("unexpected address %q", value)
		}
	}
	for _, value := range []string{"127.0.0.1:443", "[::1]:443", "[fd12::1]:443", "172.31.251.1:443"} {
		if port, err := ServicePort(value); err != nil || port != 443 {
			t.Errorf("refused %q", value)
		}
	}
}
