// timing.go|management/server/issuerstate/transport/timing.go|rev 4.2.0

package transport

import (
	"context"
	"time"
)

// Timing describes a single private exchange. The attempted phase includes
// elapsed time up to failure. Later phases remain zero. Err is nil or one
// of this package's disposition sentinels. No request data is recorded.
type Timing struct {
	TLSWrite   time.Duration // local trust checks, dial, handshake and request
	Header     time.Duration // request sent to complete, validated headers
	Body       time.Duration // header acceptance to exact body and EOF
	Verify     time.Duration // content digest, signature, final trust and teardown
	Total      time.Duration
	HTTPStatus int // recognized HTTP/1.1 status line, zero if unavailable
	Err        error
}

type timingKey struct{}

// WithTiming installs a synchronous, nonblocking observer for exchanges in
// this context. Concurrent requests can invoke the observer concurrently.
// Observing a request never extends its deadline.
func WithTiming(ctx context.Context, observe func(Timing)) context.Context {
	return context.WithValue(ctx, timingKey{}, observe)
}

type exchangeTimes struct {
	start, written, headers, eof time.Time
	status                       int
}

func (x exchangeTimes) sample(end time.Time, err error) Timing {
	t := Timing{Total: end.Sub(x.start), HTTPStatus: x.status, Err: err}
	prev := x.start
	for _, step := range []struct {
		at       time.Time
		duration *time.Duration
	}{{x.written, &t.TLSWrite}, {x.headers, &t.Header}, {x.eof, &t.Body}, {end, &t.Verify}} {
		if step.at.IsZero() {
			*step.duration = end.Sub(prev)
			break
		}
		*step.duration = step.at.Sub(prev)
		prev = step.at
	}
	return t
}
