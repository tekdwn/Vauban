package web

import (
	"io/fs"
	"strings"
	"testing"
)

func TestEmbeddedDashboardAssetsAndZeroCDNInvariant(t *testing.T) {
	requiredFiles := []string{
		"static/index.html",
		"static/styles.css",
		"static/app.js",
	}

	contents := make(map[string]string, len(requiredFiles))
	for _, f := range requiredFiles {
		raw, err := fs.ReadFile(StaticFS, f)
		if err != nil {
			t.Fatalf("missing embedded asset %q: %v", f, err)
		}
		if len(raw) == 0 {
			t.Fatalf("embedded asset %q is empty", f)
		}
		text := string(raw)
		contents[f] = text

		// Dashboard must work over an isolated air-gapped VPN with zero external CDN URLs.
		if strings.Contains(text, "http://") || strings.Contains(text, "https://") {
			t.Fatalf("embedded asset %q contains external http(s) URL (must have zero CDN dependencies)", f)
		}
	}

	html := contents["static/index.html"]
	// Verify all three required operational dashboard views are present.
	for _, section := range []string{
		"Topology &amp; Diff Matrix",
		"TLS &amp; Header Posture",
		"Remediation Queue &amp; Audit Trail",
		"view-topology",
		"view-posture",
		"view-remediation",
	} {
		if !strings.Contains(html, section) {
			t.Fatalf("index.html missing expected view section %q", section)
		}
	}

	// Verify strict CSP compatibility (no inline event handlers).
	if strings.Contains(strings.ToLower(html), "onclick=") {
		t.Fatalf("index.html must not use inline onclick handlers (strict CSP script-src 'self')")
	}
}
