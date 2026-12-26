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
	// Verify all required operational dashboard views and redesigned shell components are present.
	for _, section := range []string{
		"Topology &amp; Diff Matrix",
		"TLS &amp; Header Posture",
		"Remediation Queue &amp; Audit Trail",
		"view-overview",
		"view-topology",
		"view-posture",
		"view-remediation",
		"view-inventory",
		"view-pki",
		"sign-builder-card",
		"sheet-job",
		"sheet-policy",
		"sheet-task",
		"toast-stack",
	} {
		if !strings.Contains(html, section) {
			t.Fatalf("index.html missing expected view section %q", section)
		}
	}

	// Verify strict CSP compatibility (no inline event handlers, inline style attributes, or <style> tags)
	// and ensure no hardcoded lab token hints are shipped in the Sign-In modal.
	lowerHTML := strings.ToLower(html)
	for _, forbidden := range []string{
		"onclick=",
		"onchange=",
		"onsubmit=",
		"oninput=",
		"onkeydown=",
		"<style",
		"style=",
		"vauban-lab-admin-token",
	} {
		if strings.Contains(lowerHTML, forbidden) {
			t.Fatalf("index.html contains forbidden pattern %q (must obey strict CSP and clean sign-in invariant)", forbidden)
		}
	}
}
