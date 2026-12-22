package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/tekdwn/Vauban/pkg/protocol"
)

func TestInternalCAAndCertRoles(t *testing.T) {
	ca, err := NewRootCA("Vauban Test Root CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewRootCA failed: %v", err)
	}
	if !ca.Certificate().IsCA {
		t.Fatalf("expected Root CA certificate to have IsCA=true")
	}

	keyPEM, err := ca.KeyPEM()
	if err != nil {
		t.Fatalf("ca.KeyPEM() failed: %v", err)
	}
	reloadedCA, err := LoadCA(ca.CertPEM(), keyPEM)
	if err != nil {
		t.Fatalf("LoadCA round-trip failed: %v", err)
	}

	issueTests := []struct {
		name     string
		opts     IssueCertOptions
		wantRole CertRole
		wantErr  error
	}{
		{
			name: "issue starfort client cert",
			opts: IssueCertOptions{
				CommonName: "starfort-node-01",
				Role:       RoleStarfort,
				Validity:   12 * time.Hour,
			},
			wantRole: RoleStarfort,
		},
		{
			name: "issue sapper client cert",
			opts: IssueCertOptions{
				CommonName: "sapper-vps-01",
				Role:       RoleSapper,
				Validity:   6 * time.Hour,
			},
			wantRole: RoleSapper,
		},
		{
			name: "issue server cert with SANs",
			opts: IssueCertOptions{
				CommonName:  "vauban-server.internal",
				Role:        RoleServer,
				Validity:    24 * time.Hour,
				DNSNames:    []string{"vauban-server.internal", "localhost"},
				IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			},
			wantRole: RoleServer,
		},
		{
			name: "reject unknown OrganizationalUnit role",
			opts: IssueCertOptions{
				CommonName: "rogue-agent",
				Role:       CertRole("role:superuser"),
				Validity:   time.Hour,
			},
			wantErr: ErrInvalidCertRole,
		},
		{
			name: "reject excessive leaf TTL",
			opts: IssueCertOptions{
				CommonName: "starfort-long-lived",
				Role:       RoleStarfort,
				Validity:   30 * 24 * time.Hour,
			},
			wantErr: ErrExcessiveCertTTL,
		},
		{
			name: "reject server cert without SANs",
			opts: IssueCertOptions{
				CommonName: "vauban-server.internal",
				Role:       RoleServer,
				Validity:   time.Hour,
			},
			wantErr: ErrInvalidCertOptions,
		},
	}

	for _, tc := range issueTests {
		t.Run(tc.name, func(t *testing.T) {
			issued, err := reloadedCA.IssueCertificate(tc.opts)
			if tc.wantErr != nil {
				if err == nil || !errors.Is(err, tc.wantErr) {
					t.Fatalf("IssueCertificate error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("IssueCertificate unexpected error: %v", err)
			}
			if issued.PrivateKey.Curve != elliptic.P256() {
				t.Fatalf("expected ECDSA P-256 leaf key, got %v", issued.PrivateKey.Curve)
			}
			role, err := ExtractCertRole(issued.Certificate)
			if err != nil {
				t.Fatalf("ExtractCertRole failed: %v", err)
			}
			if role != tc.wantRole {
				t.Fatalf("ExtractCertRole = %q, want %q", role, tc.wantRole)
			}
		})
	}
}

// craftCustomOUCert signs a certificate directly with ca's private key using arbitrary OUs
// and ExtKeyUsages to verify TLS handshake defenses against malformed/conflicting role certs.
func craftCustomOUCert(t *testing.T, ca *InternalCA, ous []string, extUsages []x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99999),
		Subject: pkix.Name{
			CommonName:         "crafted-test-cert",
			OrganizationalUnit: ous,
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           extUsages,
		BasicConstraintsValid: true,
		DNSNames:              []string{"vauban-server.internal", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &priv.PublicKey, ca.privKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	tlsCert.Leaf = parsed
	return tlsCert
}

func runTLSHandshake(serverCfg, clientCfg *tls.Config) (tls.ConnectionState, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer ln.Close()

	type srvResult struct {
		state tls.ConnectionState
		err   error
	}
	srvCh := make(chan srvResult, 1)

	go func() {
		rawConn, err := ln.Accept()
		if err != nil {
			srvCh <- srvResult{err: err}
			return
		}
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))

		tlsSrv := tls.Server(rawConn, serverCfg)
		if err := tlsSrv.Handshake(); err != nil {
			srvCh <- srvResult{err: err}
			return
		}
		if _, err := tlsSrv.Write([]byte("ok")); err != nil {
			srvCh <- srvResult{err: err}
			return
		}
		srvCh <- srvResult{state: tlsSrv.ConnectionState()}
	}()

	rawCli, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer rawCli.Close()
	_ = rawCli.SetDeadline(time.Now().Add(3 * time.Second))

	tlsCli := tls.Client(rawCli, clientCfg)
	if err := tlsCli.Handshake(); err != nil {
		res := <-srvCh
		if res.err != nil {
			return tls.ConnectionState{}, res.err
		}
		return tls.ConnectionState{}, err
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(tlsCli, buf); err != nil {
		res := <-srvCh
		if res.err != nil {
			return tls.ConnectionState{}, res.err
		}
		return tls.ConnectionState{}, err
	}
	res := <-srvCh
	if res.err != nil {
		return tls.ConnectionState{}, res.err
	}
	return res.state, nil
}

func TestMTLSConfigAndRoleSeparation(t *testing.T) {
	ca, err := NewRootCA("Vauban Internal CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewRootCA: %v", err)
	}
	rogueCA, err := NewRootCA("Rogue Untrusted CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewRootCA rogue: %v", err)
	}

	srvIssued, err := ca.IssueCertificate(IssueCertOptions{
		CommonName:  "vauban-server.internal",
		Role:        RoleServer,
		DNSNames:    []string{"vauban-server.internal"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	})
	if err != nil {
		t.Fatalf("issue server cert: %v", err)
	}
	srvTLSCert, err := srvIssued.TLSCertificate()
	if err != nil {
		t.Fatalf("server TLSCertificate: %v", err)
	}

	starfortIssued, err := ca.IssueCertificate(IssueCertOptions{
		CommonName: "starfort-01",
		Role:       RoleStarfort,
	})
	if err != nil {
		t.Fatalf("issue starfort cert: %v", err)
	}
	starfortTLSCert, err := starfortIssued.TLSCertificate()
	if err != nil {
		t.Fatalf("starfort TLSCertificate: %v", err)
	}

	sapperIssued, err := ca.IssueCertificate(IssueCertOptions{
		CommonName: "sapper-01",
		Role:       RoleSapper,
	})
	if err != nil {
		t.Fatalf("issue sapper cert: %v", err)
	}
	sapperTLSCert, err := sapperIssued.TLSCertificate()
	if err != nil {
		t.Fatalf("sapper TLSCertificate: %v", err)
	}

	rogueClientIssued, err := rogueCA.IssueCertificate(IssueCertOptions{
		CommonName: "starfort-rogue",
		Role:       RoleStarfort,
	})
	if err != nil {
		t.Fatalf("issue rogue cert: %v", err)
	}
	rogueClientTLSCert, _ := rogueClientIssued.TLSCertificate()

	// Config builder guardrails: cannot build server config with a client cert or vice-versa.
	if _, err := BuildServerTLSConfig(ca.CertPool(), sapperTLSCert); !errors.Is(err, ErrUnauthorizedCertRole) {
		t.Fatalf("BuildServerTLSConfig with sapper cert error = %v, want ErrUnauthorizedCertRole", err)
	}
	if _, err := BuildClientTLSConfig(ca.CertPool(), srvTLSCert, "vauban-server.internal"); !errors.Is(err, ErrUnauthorizedCertRole) {
		t.Fatalf("BuildClientTLSConfig with server cert error = %v, want ErrUnauthorizedCertRole", err)
	}

	defaultServerTLS, err := BuildServerTLSConfig(ca.CertPool(), srvTLSCert)
	if err != nil {
		t.Fatalf("BuildServerTLSConfig default: %v", err)
	}
	starfortOnlyServerTLS, err := BuildServerTLSConfig(ca.CertPool(), srvTLSCert, RoleStarfort)
	if err != nil {
		t.Fatalf("BuildServerTLSConfig starfort-only: %v", err)
	}
	sapperOnlyServerTLS, err := BuildServerTLSConfig(ca.CertPool(), srvTLSCert, RoleSapper)
	if err != nil {
		t.Fatalf("BuildServerTLSConfig sapper-only: %v", err)
	}

	starfortClientTLS, err := BuildClientTLSConfig(ca.CertPool(), starfortTLSCert, "vauban-server.internal")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig starfort: %v", err)
	}
	sapperClientTLS, err := BuildClientTLSConfig(ca.CertPool(), sapperTLSCert, "vauban-server.internal")
	if err != nil {
		t.Fatalf("BuildClientTLSConfig sapper: %v", err)
	}

	multiOUCert := craftCustomOUCert(t, ca, []string{string(RoleStarfort), string(RoleSapper)}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	noOUCert := craftCustomOUCert(t, ca, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	serverAsClientCert := craftCustomOUCert(t, ca, []string{string(RoleServer)}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth})
	sapperImpersonatingServerCert := craftCustomOUCert(t, ca, []string{string(RoleSapper)}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})

	tests := []struct {
		name      string
		serverCfg *tls.Config
		clientCfg *tls.Config
		wantRole  CertRole
		wantErr   bool
	}{
		{
			name:      "valid TLS 1.3 handshake for role:starfort",
			serverCfg: defaultServerTLS,
			clientCfg: starfortClientTLS,
			wantRole:  RoleStarfort,
			wantErr:   false,
		},
		{
			name:      "valid TLS 1.3 handshake for role:sapper",
			serverCfg: defaultServerTLS,
			clientCfg: sapperClientTLS,
			wantRole:  RoleSapper,
			wantErr:   false,
		},
		{
			name:      "mismatched role: sapper client rejected by starfort-only server",
			serverCfg: starfortOnlyServerTLS,
			clientCfg: sapperClientTLS,
			wantErr:   true,
		},
		{
			name:      "mismatched role: starfort client rejected by sapper-only server",
			serverCfg: sapperOnlyServerTLS,
			clientCfg: starfortClientTLS,
			wantErr:   true,
		},
		{
			name:      "mismatched role: OU=server cert rejected when used as mTLS client",
			serverCfg: defaultServerTLS,
			clientCfg: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      ca.CertPool(),
				Certificates: []tls.Certificate{serverAsClientCert},
				ServerName:   "vauban-server.internal",
			},
			wantErr: true,
		},
		{
			name: "mismatched role: client rejects peer server presenting OU=role:sapper",
			serverCfg: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    ca.CertPool(),
				Certificates: []tls.Certificate{sapperImpersonatingServerCert},
			},
			clientCfg: starfortClientTLS,
			wantErr:   true,
		},
		{
			name:      "conflicting multiple OUs on client cert rejected",
			serverCfg: defaultServerTLS,
			clientCfg: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      ca.CertPool(),
				Certificates: []tls.Certificate{multiOUCert},
				ServerName:   "vauban-server.internal",
			},
			wantErr: true,
		},
		{
			name:      "missing OU on client cert rejected",
			serverCfg: defaultServerTLS,
			clientCfg: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      ca.CertPool(),
				Certificates: []tls.Certificate{noOUCert},
				ServerName:   "vauban-server.internal",
			},
			wantErr: true,
		},
		{
			name:      "client certificate from untrusted CA rejected",
			serverCfg: defaultServerTLS,
			clientCfg: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				RootCAs:      ca.CertPool(),
				Certificates: []tls.Certificate{rogueClientTLSCert},
				ServerName:   "vauban-server.internal",
			},
			wantErr: true,
		},
		{
			name:      "unauthenticated client without certificate rejected",
			serverCfg: defaultServerTLS,
			clientCfg: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    ca.CertPool(),
				ServerName: "vauban-server.internal",
			},
			wantErr: true,
		},
		{
			name:      "TLS 1.2 downgrade client rejected",
			serverCfg: defaultServerTLS,
			clientCfg: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				RootCAs:      ca.CertPool(),
				Certificates: []tls.Certificate{starfortTLSCert},
				ServerName:   "vauban-server.internal",
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			state, err := runTLSHandshake(tc.serverCfg, tc.clientCfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected TLS handshake failure, but handshake succeeded")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected TLS handshake error: %v", err)
			}
			if state.Version != tls.VersionTLS13 {
				t.Fatalf("negotiated TLS version = %x, want TLS 1.3 (%x)", state.Version, tls.VersionTLS13)
			}
			role, err := ExtractClientRoleFromTLS(&state)
			if err != nil {
				t.Fatalf("ExtractClientRoleFromTLS failed: %v", err)
			}
			if role != tc.wantRole {
				t.Fatalf("ExtractClientRoleFromTLS = %q, want %q", role, tc.wantRole)
			}
		})
	}
}

func TestCanonicalJSONDeterminism(t *testing.T) {
	docA := []byte(`{
		"z_field": [3, 2, 1],
		"a_field": { "nested_b": true, "nested_a": "hello<world>&" },
		"num": 42
	}`)
	docB := []byte(`{"a_field":{"nested_a":"hello<world>&","nested_b":true},"num":42,"z_field":[3,2,1]}`)

	canonA, err := CanonicalizeJSON(docA)
	if err != nil {
		t.Fatalf("CanonicalizeJSON(docA): %v", err)
	}
	canonB, err := CanonicalizeJSON(docB)
	if err != nil {
		t.Fatalf("CanonicalizeJSON(docB): %v", err)
	}
	if string(canonA) != string(canonB) {
		t.Fatalf("canonical JSON mismatch:\nA=%s\nB=%s", canonA, canonB)
	}

	if _, err := CanonicalizeJSON([]byte(`{"a":1} {"trailing":2}`)); !errors.Is(err, ErrCanonicalJSON) {
		t.Fatalf("expected ErrCanonicalJSON on trailing JSON data, got %v", err)
	}
}

func TestEd25519KeyPEMRoundTrip(t *testing.T) {
	pub, priv, err := GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair: %v", err)
	}
	pubPEM, err := EncodeEd25519PublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("EncodeEd25519PublicKeyPEM: %v", err)
	}
	privPEM, err := EncodeEd25519PrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodeEd25519PrivateKeyPEM: %v", err)
	}
	parsedPub, err := ParseEd25519PublicKeyPEM(pubPEM)
	if err != nil || !pub.Equal(parsedPub) {
		t.Fatalf("ParseEd25519PublicKeyPEM mismatch: err=%v", err)
	}
	parsedPriv, err := ParseEd25519PrivateKeyPEM(privPEM)
	if err != nil || !priv.Equal(parsedPriv) {
		t.Fatalf("ParseEd25519PrivateKeyPEM mismatch: err=%v", err)
	}
}

func TestRemediationTaskSigningAndVerification(t *testing.T) {
	adminPub, adminPriv, err := GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair admin: %v", err)
	}
	_, attackerPriv, err := GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair attacker: %v", err)
	}

	fixedNow := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)

	newSignedTask := func(t *testing.T, priv ed25519.PrivateKey, id string, action protocol.ActionType, params protocol.ActionParameters) protocol.SignedRemediationTask {
		t.Helper()
		task := protocol.SignedRemediationTask{
			TaskID:        id,
			TargetAgentID: "starfort-prod-01",
			Action:        action,
			Parameters:    params,
			IssuedAt:      fixedNow.Add(-30 * time.Second),
			ExpiresAt:     fixedNow.Add(10 * time.Minute),
		}
		if err := SignRemediationTask(priv, &task); err != nil {
			t.Fatalf("SignRemediationTask(%s) failed: %v", id, err)
		}
		return task
	}

	tests := []struct {
		name      string
		buildTask func(*testing.T) protocol.SignedRemediationTask
		wantErr   error
	}{
		{
			name: "valid signed ACTION_RELOAD_SERVICE",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				return newSignedTask(t, adminPriv, "task-valid-reload", protocol.ActionReloadService, protocol.ActionParameters{
					ReloadService: &protocol.ReloadServiceParams{UnitName: "sshd.service"},
				})
			},
			wantErr: nil,
		},
		{
			name: "valid signed ACTION_UPDATE_PACKAGE",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				return newSignedTask(t, adminPriv, "task-valid-pkg", protocol.ActionUpdatePackage, protocol.ActionParameters{
					UpdatePackage: &protocol.UpdatePackageParams{
						PackageName:   "openssl",
						TargetVersion: "3.0.15-1~deb12u1",
					},
				})
			},
			wantErr: nil,
		},
		{
			name: "valid signed ACTION_APPLY_FIREWALL_RULE",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				return newSignedTask(t, adminPriv, "task-valid-fw", protocol.ActionApplyFirewallRule, protocol.ActionParameters{
					ApplyFirewallRule: &protocol.ApplyFirewallRuleParams{
						Direction:  protocol.FirewallDirectionInbound,
						Decision:   protocol.FirewallDecisionDeny,
						Protocol:   protocol.ProtocolTCP,
						SourceCIDR: "203.0.113.0/24",
						Port:       443,
					},
				})
			},
			wantErr: nil,
		},
		{
			name: "tampered parameter unit_name after signing fails verification",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				tk := newSignedTask(t, adminPriv, "task-tamper-unit", protocol.ActionReloadService, protocol.ActionParameters{
					ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
				})
				tk.Parameters.ReloadService.UnitName = "postgresql.service"
				return tk
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "tampered firewall CIDR after signing fails verification",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				tk := newSignedTask(t, adminPriv, "task-tamper-cidr", protocol.ActionApplyFirewallRule, protocol.ActionParameters{
					ApplyFirewallRule: &protocol.ApplyFirewallRuleParams{
						Direction:  protocol.FirewallDirectionInbound,
						Decision:   protocol.FirewallDecisionAllow,
						Protocol:   protocol.ProtocolTCP,
						SourceCIDR: "10.10.0.0/16",
						Port:       22,
					},
				})
				tk.Parameters.ApplyFirewallRule.SourceCIDR = "0.0.0.0/0"
				return tk
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "tampered expiration timestamp extended after signing fails verification",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				tk := newSignedTask(t, adminPriv, "task-tamper-exp", protocol.ActionReloadService, protocol.ActionParameters{
					ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
				})
				tk.ExpiresAt = tk.ExpiresAt.Add(1 * time.Hour)
				return tk
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "tampered signature byte fails verification",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				tk := newSignedTask(t, adminPriv, "task-tamper-sig", protocol.ActionReloadService, protocol.ActionParameters{
					ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
				})
				raw, _ := base64.StdEncoding.DecodeString(tk.Signature)
				raw[0] ^= 0xff
				tk.Signature = base64.StdEncoding.EncodeToString(raw)
				return tk
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "signed by unauthorized attacker Ed25519 key fails verification",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				return newSignedTask(t, attackerPriv, "task-wrong-key", protocol.ActionReloadService, protocol.ActionParameters{
					ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
				})
			},
			wantErr: ErrInvalidSignature,
		},
		{
			name: "valid signature for different target_agent_id rejected",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				tk := protocol.SignedRemediationTask{
					TaskID:        "task-other-agent",
					TargetAgentID: "starfort-prod-02",
					Action:        protocol.ActionReloadService,
					Parameters: protocol.ActionParameters{
						ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
					},
					IssuedAt:  fixedNow.Add(-time.Minute),
					ExpiresAt: fixedNow.Add(5 * time.Minute),
				}
				if err := SignRemediationTask(adminPriv, &tk); err != nil {
					t.Fatalf("SignRemediationTask: %v", err)
				}
				return tk
			},
			wantErr: ErrAgentIDMismatch,
		},
		{
			name: "expired task rejected even with valid signature",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				tk := protocol.SignedRemediationTask{
					TaskID:        "task-expired",
					TargetAgentID: "starfort-prod-01",
					Action:        protocol.ActionReloadService,
					Parameters: protocol.ActionParameters{
						ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
					},
					IssuedAt:  fixedNow.Add(-20 * time.Minute),
					ExpiresAt: fixedNow.Add(-1 * time.Second),
				}
				if err := SignRemediationTask(adminPriv, &tk); err != nil {
					t.Fatalf("SignRemediationTask: %v", err)
				}
				return tk
			},
			wantErr: ErrTaskExpired,
		},
		{
			name: "future issued_at beyond max clock skew rejected",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				tk := protocol.SignedRemediationTask{
					TaskID:        "task-future",
					TargetAgentID: "starfort-prod-01",
					Action:        protocol.ActionReloadService,
					Parameters: protocol.ActionParameters{
						ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
					},
					IssuedAt:  fixedNow.Add(5 * time.Minute),
					ExpiresAt: fixedNow.Add(15 * time.Minute),
				}
				if err := SignRemediationTask(adminPriv, &tk); err != nil {
					t.Fatalf("SignRemediationTask: %v", err)
				}
				return tk
			},
			wantErr: ErrTaskIssuedInFuture,
		},
		{
			name: "task exceeding maximum TTL rejected",
			buildTask: func(t *testing.T) protocol.SignedRemediationTask {
				tk := protocol.SignedRemediationTask{
					TaskID:        "task-excessive-ttl",
					TargetAgentID: "starfort-prod-01",
					Action:        protocol.ActionReloadService,
					Parameters: protocol.ActionParameters{
						ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
					},
					IssuedAt:  fixedNow,
					ExpiresAt: fixedNow.Add(72 * time.Hour),
				}
				if err := SignRemediationTask(adminPriv, &tk); err != nil {
					t.Fatalf("SignRemediationTask: %v", err)
				}
				return tk
			},
			wantErr: ErrTaskTTLExceeded,
		},
	}

	verifier, err := NewRemediationVerifier(
		adminPub,
		WithAgentID("starfort-prod-01"),
		WithClock(func() time.Time { return fixedNow }),
		WithMaxClockSkew(1*time.Minute),
		WithMaxTaskTTL(24*time.Hour),
	)
	if err != nil {
		t.Fatalf("NewRemediationVerifier: %v", err)
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			task := tc.buildTask(t)
			err := verifier.Verify(&task)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Verify() unexpected error: %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}

	t.Run("replay mitigation blocks duplicate task and nonce reuse without burning unverified nonces", func(t *testing.T) {
		legit := newSignedTask(t, adminPriv, "task-replay-check-1", protocol.ActionReloadService, protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
		})

		// First: an attacker sends a forged signature reusing legit's Nonce and TaskID before legit arrives.
		forged := legit
		forged.Parameters = protocol.ActionParameters{
			ReloadService: &protocol.ReloadServiceParams{UnitName: "sshd.service"},
		}
		if err := verifier.Verify(&forged); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("forged task error = %v, want ErrInvalidSignature", err)
		}

		// Legitimate signed task must still succeed (unauthenticated traffic must not poison replay cache).
		if err := verifier.Verify(&legit); err != nil {
			t.Fatalf("legit task failed after forged attempt: %v", err)
		}

		// Exact replay of legitimate signed task must be rejected.
		if err := verifier.Verify(&legit); !errors.Is(err, ErrTaskReplayed) {
			t.Fatalf("exact replay error = %v, want ErrTaskReplayed", err)
		}

		// Distinct task reusing the same consumed Nonce must also be rejected.
		reusedNonceTask := protocol.SignedRemediationTask{
			TaskID:        "task-replay-check-2",
			TargetAgentID: "starfort-prod-01",
			Nonce:         legit.Nonce,
			Action:        protocol.ActionReloadService,
			Parameters: protocol.ActionParameters{
				ReloadService: &protocol.ReloadServiceParams{UnitName: "nginx.service"},
			},
			IssuedAt:  fixedNow,
			ExpiresAt: fixedNow.Add(5 * time.Minute),
		}
		if err := SignRemediationTask(adminPriv, &reusedNonceTask); err != nil {
			t.Fatalf("SignRemediationTask reused nonce: %v", err)
		}
		if err := verifier.Verify(&reusedNonceTask); !errors.Is(err, ErrTaskReplayed) {
			t.Fatalf("nonce reuse error = %v, want ErrTaskReplayed", err)
		}
	})
}
