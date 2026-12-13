//go:build e2e && linux

package harness

import (
	"context"
	"os"
)

const (
	// vllmStreamPort serves the same wire shapes as an SSE stream. See the
	// nginx config for why streaming lives on its own listener.
	// VLLMModel is the served model id the mock advertises and echoes back. It
	// matches a real small model commonly served by vLLM so the provider's
	// enumerated model and the client's request line up.
	VLLMModel = "Qwen/Qwen2.5-0.5B-Instruct"
	// VLLMUnlistedModel is a second id the mock's model listing advertises but
	// no test provider enumerates, so a filtered listing is observably shorter
	// than the upstream's own.
	VLLMUnlistedModel = "Qwen/Qwen2.5-7B-Instruct"
)

// Token counts the mock reports per wire shape. Tests assert on these rather
// than on "> 0" so a response parsed with the wrong provider's parser (which
// would read a different field, or none) fails loudly instead of passing on
// a coincidental non-zero.
const (
	// VLLMChatInputTokens / VLLMChatOutputTokens ride the OpenAI usage block.
	VLLMChatInputTokens  = 11
	VLLMChatOutputTokens = 2
	// VLLMMessagesInputTokens / VLLMMessagesOutputTokens ride the Anthropic
	// usage block, whose field names the OpenAI parser cannot read.
	VLLMMessagesInputTokens  = 17
	VLLMMessagesOutputTokens = 3
)

// Token counts the streaming surface reports. They differ from the
// non-streaming ones on purpose: a test that asserts these numbers proves the
// SSE accumulator ran, rather than a buffered JSON body having been parsed.
//
// Input and cache-read arrive on message_start; output arrives on
// message_delta and supersedes the seed value message_start carries. Any
// parser that cannot read message_start reports zero input tokens — which is
// exactly the bug these counts exist to catch.
const (
	VLLMStreamInputTokens     = 29
	VLLMStreamOutputTokens    = 5
	VLLMStreamCacheReadTokens = 7
)

// vllmNginxConf emulates a vLLM OpenAI-compatible server over plain HTTP (vLLM's
// default: no TLS, port 8000), and additionally answers the wire shapes the
// other catalog surfaces speak so one mock can stand in for every provider the
// proxy routes to. Running actual vLLM in CI is infeasible (GPU + multi-GB model
// download), so this stands in for the wire contract the proxy depends on.
//
// Each shape answers with its own vendor's usage block, so a response parsed
// under the wrong surface meters zero rather than passing by accident:
//
//   - /v1/chat/completions (and any unmatched path): OpenAI chat completion.
//   - /v1/messages: Anthropic Messages, snake_case usage plus a cache bucket.
//   - /model/{id}/invoke: Bedrock InvokeModel, which carries the Anthropic body.
//   - the token-counting endpoints: a count, with no usage block at all.
//
// The model listing advertises two models so a policy that authorises one
// produces an observably shorter list than the upstream's own.
const vllmNginxConf = `pid /tmp/nginx.pid;
events {}
http {
  server {
    listen 8000;
    location = /v1/models {
      default_type application/json;
      return 200 '{"object":"list","data":[{"id":"Qwen/Qwen2.5-0.5B-Instruct","object":"model","owned_by":"vllm"},{"id":"Qwen/Qwen2.5-7B-Instruct","object":"model","owned_by":"vllm"}]}';
    }
    location = /v1/messages {
      default_type application/json;
      return 200 '{"id":"msg_e2e","type":"message","role":"assistant","model":"claude-sonnet-5","content":[{"type":"text","text":"pong"}],"stop_reason":"end_turn","usage":{"input_tokens":17,"output_tokens":3,"cache_read_input_tokens":5}}';
    }
    location = /v1/messages/count_tokens {
      default_type application/json;
      return 200 '{"input_tokens":7}';
    }
    location ~ ^/model/.+/invoke$ {
      default_type application/json;
      return 200 '{"id":"msg_e2e_bedrock","type":"message","role":"assistant","content":[{"type":"text","text":"pong"}],"stop_reason":"end_turn","usage":{"input_tokens":17,"output_tokens":3,"cache_read_input_tokens":5}}';
    }
    location ~ ^/model/.+/count-tokens$ {
      default_type application/json;
      return 200 '{"inputTokens":9}';
    }
    location = /api/hello {
      return 200;
    }
    location = /inference-profiles {
      default_type application/json;
      return 200 '{"inferenceProfileSummaries":[{"inferenceProfileId":"us.anthropic.claude-sonnet-5","status":"ACTIVE"}]}';
    }
    location / {
      default_type application/json;
      return 200 '{"id":"chatcmpl-e2e-vllm","object":"chat.completion","created":1700000000,"model":"Qwen/Qwen2.5-0.5B-Instruct","choices":[{"index":0,"message":{"role":"assistant","content":"pong"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":2,"total_tokens":13}}';
    }
  }

  # The streaming surface, on its own port so the response content type is a
  # property of the listener rather than of a per-request branch: nginx sets
  # Content-Type from default_type, which cannot be varied inside an "if", and
  # a second Content-Type via add_header would leave the proxy reading the
  # wrong one. A provider record pointed at this port streams every answer.
  #
  # Input and cache-read tokens ride message_start, output rides message_delta
  # — the split that makes a stream different from a buffered body, and the
  # reason a parser that ignores message_start meters input as zero.
  server {
    listen 8001;
    location = /v1/messages {
      default_type text/event-stream;
      return 200 'event: message_start
data: {"type":"message_start","message":{"id":"msg_e2e_stream","type":"message","role":"assistant","model":"claude-sonnet-5","content":[],"usage":{"input_tokens":29,"output_tokens":1,"cache_read_input_tokens":7}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"pong"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}

event: message_stop
data: {"type":"message_stop"}

';
    }
    location / {
      default_type text/event-stream;
      return 200 'data: {"choices":[{"delta":{"content":"pong"}}]}

data: {"choices":[],"usage":{"prompt_tokens":29,"completion_tokens":5,"total_tokens":34}}

data: [DONE]

';
    }
  }
}
`

// VLLM supplies native upstream HTTP test responses.
type VLLM struct {
	*nginxFixture
	URL       string
	StreamURL string
}

func StartVLLM(ctx context.Context, c *Combined) (*VLLM, error) {
	workDir, err := os.MkdirTemp("", "nb-e2e-vllm-*")
	if err != nil {
		return nil, err
	}
	fixture, err := startNginx(ctx, c, workDir, vllmNginxConf, "8000", "8001")
	if err != nil {
		return nil, err
	}
	return &VLLM{nginxFixture: fixture, URL: "http://" + fixture.ns.ip + ":8000", StreamURL: "http://" + fixture.ns.ip + ":8001"}, nil
}
