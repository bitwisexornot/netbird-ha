// observer_bounds_test.go|management/internals/modules/mcpapi/observer_bounds_test.go|rev 4.2.0
package mcpapi

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSignalFrame(t *testing.T) {
	const ready = "HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\n"
	const unavailable = "HTTP/1.1 503 Service Unavailable\r\nCache-Control: no-store\r\n"
	for _, tc := range []struct {
		name, raw string
		want      int
	}{
		{"ready", ready + "\r\n", 1},
		{"negative", unavailable + "Content-Length: 0\r\n\r\n", 0},
		{"closeDelimited", unavailable + "\r\n", 0},
		{"body204", ready + "\r\nx", -1},
		{"length204", ready + "Content-Length: 1\r\n\r\n", -1},
		{"duplicate", ready + "Cache-Control: no-store\r\n\r\n", -1},
		{"trailer", ready + "Trailer: X-Event\r\n\r\n", -1},
		{"transfer", ready + "Transfer-Encoding: chunked\r\n\r\n", -1},
		{"compressed", unavailable + "Content-Encoding: gzip\r\n\r\n", -1},
		{"duplicateLength", unavailable + "Content-Length: 0\r\nContent-Length: 0\r\n\r\n", -1},
		{"prefix", "HTTP/1.1 100 Continue\r\n\r\n" + ready + "\r\n", -1},
		{"wrongVersion", "HTTP/1.0 204 No Content\r\nCache-Control: no-store\r\n\r\n", -1},
		{"folded", ready + " extra\r\n\r\n", -1},
		{"large", ready + "X-Fill: " + strings.Repeat("a", 4096) + "\r\n\r\n", -1},
		{"truncated", unavailable, -1},
		{"body503", unavailable + "\r\nX", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			if result := signalResponse(strings.NewReader(tc.raw), beginTrace("arm_A", start, start.Add(time.Second))); result != tc.want {
				t.Fatal("unexpected classification", result)
			}
		})
	}
}

func TestPairContradiction(t *testing.T) {
	op, _ := lookup("get_cluster_health")
	for _, tc := range []struct {
		arms, ready string
		valid       bool
	}{
		{"0", "false", true}, {"1", "false", true}, {"2", "true", true}, {"0", "true", false}, {"1", "true", false}, {"2", "false", false}, {"3", "true", false},
	} {
		out := projectSample(unavailable(), op, sample{10, 13, map[string]json.RawMessage{"arms": []byte(tc.arms), "ready": []byte(tc.ready)}}, 10, false)
		_, has := out["values"]
		if has != tc.valid || (out["status"] == "current") != tc.valid {
			t.Fatal(tc.arms, tc.ready, out)
		}
	}
}

func TestExpiredPublisherDispatch(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := PublishSocket("/missing", a, time.Now().Add(-time.Second)); err == nil {
		t.Fatal("late dispatch accepted")
	}
}
