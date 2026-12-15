//go:build e2e && linux

package harness

import (
	"strconv"
	"strings"
)

// renderCombined substitutes only fixed, non-secret values in the guest-owned template.
func renderCombined(template, exposedURL, dataDir string, geolocation bool) string {
	return strings.NewReplacer("@EXPOSED_URL@", exposedURL, "@DATA_DIR@", dataDir, "@DISABLE_GEOLITE_UPDATE@", strconv.FormatBool(!geolocation)).Replace(template)
}

const (
	// PricingDefaultsFileName is the basename of the operator-supplied LLM
	// pricing defaults file the combined server is configured to load. Written
	// into the bind-mounted datadir by StartCombined.
	PricingDefaultsFileName = "e2e_llm_pricing.yaml"

	// PricedDefaultModel is a real catalog model (openai surface) whose rates the
	// defaults file below REPLACES. Tests drive it against the mock vLLM upstream
	// and assert the file's rates were billed, which is only true if the file
	// travelled: config → LoadFile → DefaultTable → synthesizer → the proxy's
	// cost_meter defaults table.
	PricedDefaultModel = "gpt-4.1-mini"
	// PricedDefaultInputPer1k / PricedDefaultOutputPer1k are deliberately odd
	// values that no compiled-in catalog entry carries (gpt-4.1-mini ships as
	// 0.0004 / 0.0016), so a test asserting them cannot pass on the built-in
	// table.
	PricedDefaultInputPer1k  = 0.0123
	PricedDefaultOutputPer1k = 0.0456
)

// pricingDefaultsYAML is the operator-supplied pricing defaults file. Its schema
// is surface -> model -> per-1k rates. Entries replace the compiled-in entry for
// the same surface+model whole; every other model keeps its built-in rates, so
// this file overriding one model must not disturb the rest of the table.
const pricingDefaultsYAML = `openai:
  gpt-4.1-mini:
    input_per_1k: 0.0123
    output_per_1k: 0.0456
`
