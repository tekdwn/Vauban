package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSapperConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{
			name: "valid sapper config with defaults",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "ca.crt",
				"client_cert_path": "sapper.crt",
				"client_key_path": "sapper.key",
				"allowed_targets": ["edge.vauban.example.com", "203.0.113.0/24"],
				"ownership_txt_token": "vauban-verify-token-998877"
			}`,
			wantErr: nil,
		},
		{
			name: "rejects empty allowed_targets",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "ca.crt",
				"client_cert_path": "sapper.crt",
				"client_key_path": "sapper.key",
				"allowed_targets": [],
				"ownership_txt_token": "vauban-verify-token-998877"
			}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "rejects missing ownership_txt_token",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "ca.crt",
				"client_cert_path": "sapper.crt",
				"client_key_path": "sapper.key",
				"allowed_targets": ["edge.vauban.example.com"]
			}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "rejects excessive requests_per_second cap",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "ca.crt",
				"client_cert_path": "sapper.crt",
				"client_key_path": "sapper.key",
				"allowed_targets": ["edge.vauban.example.com"],
				"ownership_txt_token": "vauban-verify-token-998877",
				"requests_per_second": 500.0
			}`,
			wantErr: ErrInvalidConfig,
		},
		{
			name: "rejects CRLF header injection in user_agent",
			raw: `{
				"server_url": "https://vauban-server.internal:8443",
				"ca_cert_path": "ca.crt",
				"client_cert_path": "sapper.crt",
				"client_key_path": "sapper.key",
				"allowed_targets": ["edge.vauban.example.com"],
				"ownership_txt_token": "vauban-verify-token-998877",
				"user_agent": "Vauban\r\nX-Injected: evil"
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
			if cfg.Concurrency() != DefaultMaxConcurrency || cfg.RPS() != DefaultRequestsPerSecond {
				t.Fatalf("unexpected defaults: concurrency=%d rps=%f", cfg.Concurrency(), cfg.RPS())
			}
		})
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "sapper.json")
	_ = os.WriteFile(p, []byte(`{
		"server_url": "https://vauban-server.internal:8443",
		"ca_cert_path": "ca.crt",
		"client_cert_path": "sapper.crt",
		"client_key_path": "sapper.key",
		"allowed_targets": ["edge.vauban.example.com"],
		"ownership_txt_token": "vauban-verify-token-998877"
	}`), 0o600)
	if _, err := LoadFile(p); err != nil {
		t.Fatalf("LoadFile valid file failed: %v", err)
	}
}
