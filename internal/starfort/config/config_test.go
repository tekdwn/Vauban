package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestConfigParseAndValidation(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{
			name: "valid configuration with defaults and allowlist",
			raw: `{
				"server_url": "https://vauban-server.internal:8443/",
				"ca_cert_path": "/etc/vauban/ca.crt",
				"client_cert_path": "/etc/vauban/starfort.crt",
				"client_key_path": "/etc/vauban/starfort.key",
				"admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub",
				"allowlist": {
					"allowed_services": ["nginx.service", "sshd.service"],
					"allowed_packages": ["openssl", "openssh-server"],
					"allowed_firewall_ports": [22, 443, 5432]
				}
			}`,
			wantErr: nil,
		},
		{
			name: "rejects plaintext http server_url",
			raw: `{
				"server_url": "http://vauban-server.internal:8443",
				"ca_cert_path": "/etc/vauban/ca.crt",
				"client_cert_path": "/etc/vauban/starfort.crt",
				"client_key_path": "/etc/vauban/starfort.key",
				"admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub"
			}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "rejects shell metacharacter in allowed_services",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "/etc/vauban/ca.crt",
				"client_cert_path": "/etc/vauban/starfort.crt",
				"client_key_path": "/etc/vauban/starfort.key",
				"admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub",
				"allowlist": {
					"allowed_services": ["nginx.service;id"]
				}
			}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "rejects leading hyphen flag injection in allowed_packages",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "/etc/vauban/ca.crt",
				"client_cert_path": "/etc/vauban/starfort.crt",
				"client_key_path": "/etc/vauban/starfort.key",
				"admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub",
				"allowlist": {
					"allowed_packages": ["--option=evil"]
				}
			}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "rejects excessive poll_jitter_fraction",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "/etc/vauban/ca.crt",
				"client_cert_path": "/etc/vauban/starfort.crt",
				"client_key_path": "/etc/vauban/starfort.key",
				"admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub",
				"poll_jitter_fraction": 0.85
			}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "rejects unknown JSON fields",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "/etc/vauban/ca.crt",
				"client_cert_path": "/etc/vauban/starfort.crt",
				"client_key_path": "/etc/vauban/starfort.key",
				"admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub",
				"exec_shell": "/bin/sh"
			}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "valid kubernetes configuration and allowed_k8s_namespaces",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "/etc/vauban/ca.crt",
				"client_cert_path": "/etc/vauban/starfort.crt",
				"client_key_path": "/etc/vauban/starfort.key",
				"admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub",
				"cluster_name": "prod-eu",
				"kube_enabled": true,
				"kube_api_server": "https://kubernetes.default.svc",
				"kube_node_name": "worker-01",
				"allowlist": {
					"allowed_k8s_namespaces": ["apps", "ingress-nginx"]
				}
			}`,
			wantErr: nil,
		},
		{
			name: "rejects non-RFC1123 allowed_k8s_namespaces",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "/etc/vauban/ca.crt",
				"client_cert_path": "/etc/vauban/starfort.crt",
				"client_key_path": "/etc/vauban/starfort.key",
				"admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub",
				"allowlist": {
					"allowed_k8s_namespaces": ["BAD_NS"]
				}
			}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "rejects plaintext http kube_api_server",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "/etc/vauban/ca.crt",
				"client_cert_path": "/etc/vauban/starfort.crt",
				"client_key_path": "/etc/vauban/starfort.key",
				"admin_ed25519_pub_path": "/etc/vauban/admin_ed25519.pub",
				"kube_api_server": "http://kubernetes.default.svc"
			}`,
			wantErr: ErrInvalidConfig,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.raw))
			if tc.wantErr != nil {
				if err == nil || !errors.Is(err, tc.wantErr) {
					t.Fatalf("Parse() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse() unexpected error: %v", err)
			}
			if cfg.ServerName != "vauban-server.internal" {
				t.Fatalf("ServerName = %q, want vauban-server.internal", cfg.ServerName)
			}
			if cfg.PollInterval() != 30*time.Second {
				t.Fatalf("PollInterval() = %s, want 30s", cfg.PollInterval())
			}
		})
	}

	// Verify LoadFile from disk.
	dir := t.TempDir()
	p := filepath.Join(dir, "starfort.json")
	if err := os.WriteFile(p, []byte(`{
		"server_url": "https://vauban-server.internal:8443",
		"ca_cert_path": "ca.crt",
		"client_cert_path": "client.crt",
		"client_key_path": "client.key",
		"admin_ed25519_pub_path": "admin.pub"
	}`), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := LoadFile(p); err != nil {
		t.Fatalf("LoadFile valid 0600 file failed: %v", err)
	}
}
