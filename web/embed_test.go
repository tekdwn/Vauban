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

	// Verify strict CSP compatibility (no inline event handlers or inline style attributes/blocks).
	lowerHTML := strings.ToLower(html)
	for _, forbidden := range []string{
		"onclick=",
		"onchange=",
		"onsubmit=",
		"oninput=",
		"<style",
		"style=",
		"vauban-lab-admin-token",
	} {
		if strings.Contains(lowerHTML, forbidden) {
			t.Fatalf("index.html contains forbidden pattern %q (violates strict CSP or security hygiene)", forbidden)
		}
	}

	// Verify dynamic SVG supervision map, node inspector, offline sign builder, and action sheets exist.
	for _, marker := range []string{
		"supervision-svg",
		"map-viewport",
		"node-inspector",
		"topology-mode-switch",
		"sign-builder-card",
		"starfort-actions-key",
		"Inside · starfort",
		"Outside · sapper",
		"sheet-audit",
		"sheet-policy",
		"sheet-task",
		"toast-stack",
		"control-mode-badge",
		"ssh-guard-modal",
		"bld-host-caps",
		"bld-dispatch-btn",
	} {
		if !strings.Contains(html, marker) {
			t.Fatalf("index.html missing expected reworked UI component %q", marker)
		}
	}

	rawJS := contents["static/app.js"]
	for _, uxMarker := range []string{
		"Exposed Port",
		"Expiring Certificate",
		"Untrusted / Weak TLS",
		"Missing HTTP Headers",
		"Direct starfort fix",
		"Host fix + starfort reload",
		"Active control",
		"Offline signing",
		"Action dispatcher",
		"Allow in policy",
		"Block port now",
		"Host is read-only",
		"Not in host allowlist",
		"/api/v1/admin/status",
		"/api/v1/admin/remediations/dispatch",
	} {
		if !strings.Contains(rawJS, uxMarker) {
			t.Fatalf("app.js missing expected plain-language UX label %q", uxMarker)
		}
	}

	js := strings.ToLower(rawJS)
	if strings.Contains(js, "style=") || strings.Contains(js, ".style.") {
		t.Fatalf("app.js must not mutate inline styles under strict CSP style-src 'self'")
	}
}
