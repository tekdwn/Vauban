// Command vauban-server runs the Vauban central control plane, correlation
// engine, and REST/web dashboard server on a private administrative network,
// and provides the `vauban-server pki` subcommand for PKI & Ed25519 bootstrapping.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/tekdwn/Vauban/internal/correlator"
	"github.com/tekdwn/Vauban/internal/server"
	"github.com/tekdwn/Vauban/internal/store"
	"github.com/tekdwn/Vauban/pkg/crypto"
	"github.com/tekdwn/Vauban/pkg/protocol"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vauban-server error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "pki":
			return runPKI(args[1:], stdout, stderr)
		case "serve":
			return runServe(args[1:], stdout, stderr)
		case "-h", "--help", "help":
			printRootUsage(stdout)
			return nil
		}
	}
	return runServe(args, stdout, stderr)
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  vauban-server [serve] [flags]
  vauban-server pki <bootstrap|ca|issue|keygen> [flags]

Subcommands:
  serve    Start the dual-listener mTLS agent & local management control plane (default)
  pki      Bootstrap internal Root CA, issue server/agent certs, and generate Ed25519 keys`)
}

func runServe(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-server serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	dbPath := fs.String("db", "vauban.db", "SQLite database file path (or :memory:)")
	agentListen := fs.String("agent-listen", "0.0.0.0:8443", "mTLS agent listener address (TLS 1.3)")
	adminListen := fs.String("admin-listen", "127.0.0.1:9444", "Local/VPN management & dashboard listener address")
	adminHostsCSV := fs.String("admin-allowed-hosts", "", "Optional comma-separated extra Host header names allowed on admin listener")
	caCertPath := fs.String("ca-cert", "", "Path to Vauban Root CA PEM certificate")
	serverCertPath := fs.String("server-cert", "", "Path to vauban-server X.509 PEM certificate (OU=server)")
	serverKeyPath := fs.String("server-key", "", "Path to vauban-server ECDSA PEM private key")
	issuingCACertPath := fs.String("issuing-ca-cert", "", "Optional Intermediate Issuing CA cert PEM for automated mTLS leaf renewal (keeps Root CA offline)")
	issuingCAKeyPath := fs.String("issuing-ca-key", "", "Optional Intermediate Issuing CA key PEM for automated mTLS leaf renewal")
	adminTLSCertPath := fs.String("admin-tls-cert", "", "Optional TLS certificate PEM to enable HTTPS (TLS 1.3) on the admin listener")
	adminTLSKeyPath := fs.String("admin-tls-key", "", "Optional TLS private key PEM for the admin listener")
	adminTokenFile := fs.String("admin-token-file", os.Getenv("VAUBAN_ADMIN_TOKEN_FILE"), "Path to 0600 file containing mandatory admin Bearer token (recommended over CLI flag)")
	adminTokenFlag := fs.String("admin-token", "", "Admin Bearer token (prefer VAUBAN_ADMIN_TOKEN_FILE or VAUBAN_ADMIN_TOKEN to avoid argv exposure)")
	modeFlag := fs.String("mode", string(protocol.ControlModeOffline), "Control-plane remediation signing mode: \"offline\" (air-gapped default) or \"active\" (opt-in pull-only order dispatch)")
	adminEd25519PubPath := fs.String("admin-ed25519-pub", "", "Optional path to admin Ed25519 public key PEM")
	adminEd25519KeyPath := fs.String("admin-ed25519-key", "", "Path to 0600 admin Ed25519 private key PEM (required when -mode=active; forbidden when -mode=offline)")
	publicAgentURL := fs.String("public-agent-url", "", "Optional external https://host:port URL advertised to enrolling agents for mTLS traffic")
	publicEnrollURL := fs.String("public-enroll-url", "", "Optional external http(s)://host:port URL advertised in one-line enrollment commands")
	agentBinDir := fs.String("agent-bin-dir", "/usr/local/bin", "Directory containing pre-built starfort and sapper binaries for /api/v1/enroll/binary/{role}")
	k8sImage := fs.String("k8s-image", "ghcr.io/tekdwn/vauban:latest", "Container image referenced by /api/v1/enroll/k8s.yaml DaemonSet manifests")

	if err := fs.Parse(args); err != nil {
		return err
	}

	controlMode := protocol.ControlMode(strings.TrimSpace(*modeFlag))
	if !controlMode.IsValid() {
		return fmt.Errorf("invalid -mode %q (expected %q or %q)", *modeFlag, protocol.ControlModeOffline, protocol.ControlModeActive)
	}
	trimmedPrivKeyPath := strings.TrimSpace(*adminEd25519KeyPath)
	if controlMode == protocol.ControlModeOffline && trimmedPrivKeyPath != "" {
		return errors.New("-admin-ed25519-key is forbidden when -mode=offline (keep the Ed25519 private key air-gapped or explicitly set -mode=active)")
	}
	if controlMode == protocol.ControlModeActive && trimmedPrivKeyPath == "" {
		return errors.New("-admin-ed25519-key is required when -mode=active")
	}
	var adminPriv ed25519.PrivateKey
	if trimmedPrivKeyPath != "" {
		var err error
		adminPriv, err = loadAdminEd25519PrivateKeyFile(trimmedPrivKeyPath)
		if err != nil {
			return err
		}
	}

	if *caCertPath == "" || *serverCertPath == "" || *serverKeyPath == "" {
		return errors.New("-ca-cert, -server-cert, and -server-key are required (run `vauban-server pki` to bootstrap)")
	}

	token, err := resolveAdminToken(*adminTokenFile, *adminTokenFlag)
	if err != nil {
		return err
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	caCertPEM, err := os.ReadFile(*caCertPath)
	if err != nil {
		return fmt.Errorf("read CA certificate %q: %w", *caCertPath, err)
	}
	caPool, err := parseCertPoolFromPEM(caCertPEM, *caCertPath)
	if err != nil {
		return err
	}
	var issuingCA *crypto.InternalCA
	if *issuingCACertPath != "" || *issuingCAKeyPath != "" {
		if *issuingCACertPath == "" || *issuingCAKeyPath == "" {
			return errors.New("both -issuing-ca-cert and -issuing-ca-key are required when enabling mTLS leaf renewal")
		}
		icCert, err := os.ReadFile(*issuingCACertPath)
		if err != nil {
			return fmt.Errorf("read issuing CA cert: %w", err)
		}
		icKey, err := os.ReadFile(*issuingCAKeyPath)
		if err != nil {
			return fmt.Errorf("read issuing CA key: %w", err)
		}
		issuingCA, err = crypto.LoadCA(icCert, icKey)
		if err != nil {
			return fmt.Errorf("load issuing CA: %w", err)
		}
	}

	srvCert, err := tls.LoadX509KeyPair(*serverCertPath, *serverKeyPath)
	if err != nil {
		return fmt.Errorf("load server keypair: %w", err)
	}
	certMgr, err := newServerCertManager(srvCert, *serverCertPath, *serverKeyPath, issuingCA, defaultServerLeafTTL, nil, stderr)
	if err != nil {
		return err
	}
	if _, err := certMgr.MaybeRenew(); err != nil {
		fmt.Fprintf(stderr, "vauban-server warning: startup server cert renewal failed: %v\n", err)
	}
	activeSrvCert, err := certMgr.GetCertificate(nil)
	if err != nil {
		return err
	}
	tlsCfg, err := crypto.BuildServerTLSConfigWithRevocation(caPool, *activeSrvCert, func(cert *x509.Certificate) bool {
		revoked, rErr := st.IsCertificateRevoked(context.Background(), crypto.CertificateSerialHex(cert))
		return rErr != nil || revoked
	})
	if err != nil {
		return fmt.Errorf("build strict TLS 1.3 mTLS config: %w", err)
	}
	tlsCfg.Certificates = nil
	tlsCfg.GetCertificate = certMgr.GetCertificate

	var adminTLS *tls.Config
	if *adminTLSCertPath != "" || *adminTLSKeyPath != "" {
		if *adminTLSCertPath == "" || *adminTLSKeyPath == "" {
			return errors.New("both -admin-tls-cert and -admin-tls-key must be set to enable TLS on the admin listener")
		}
		adminKeyPair, err := tls.LoadX509KeyPair(*adminTLSCertPath, *adminTLSKeyPath)
		if err != nil {
			return fmt.Errorf("load admin TLS keypair: %w", err)
		}
		adminTLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{adminKeyPair},
		}
	}

	var adminPub ed25519.PublicKey
	var adminPubPEM []byte
	if *adminEd25519PubPath != "" {
		pubBytes, err := os.ReadFile(*adminEd25519PubPath)
		if err != nil {
			return fmt.Errorf("read admin Ed25519 public key: %w", err)
		}
		adminPub, err = crypto.ParseEd25519PublicKeyPEM(pubBytes)
		if err != nil {
			return fmt.Errorf("parse admin Ed25519 public key: %w", err)
		}
		adminPubPEM = pubBytes
	}

	corr := correlator.New(st, nil)
	cp, err := server.New(server.Config{
		Store:              st,
		Correlator:         corr,
		AgentTLSConfig:     tlsCfg,
		AdminTLSConfig:     adminTLS,
		AgentListenAddr:    *agentListen,
		AdminListenAddr:    *adminListen,
		AllowedAdminHosts:  splitCSV(*adminHostsCSV),
		AdminToken:         token,
		ControlMode:        controlMode,
		AdminEd25519Pub:    adminPub,
		AdminEd25519PubPEM: adminPubPEM,
		AdminEd25519Priv:   adminPriv,
		CACertPEM:          caCertPEM,
		IssuingCA:          issuingCA,
		PublicAgentURL:     *publicAgentURL,
		PublicEnrollURL:    *publicEnrollURL,
		AgentBinDir:        *agentBinDir,
		K8sImage:           *k8sImage,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if issuingCA != nil {
		go func() {
			ticker := time.NewTicker(serverCertRenewCheckPeriod)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if _, err := certMgr.MaybeRenew(); err != nil {
						fmt.Fprintf(stderr, "vauban-server warning: server cert renewal failed: %v\n", err)
					}
				}
			}
		}()
	}

	adminScheme := "http"
	if adminTLS != nil {
		adminScheme = "https"
	}
	modeDesc := string(protocol.ControlModeOffline)
	if controlMode == protocol.ControlModeActive {
		modeDesc = "active (pull-only order dispatch)"
	}
	fmt.Fprintf(stdout, "vauban-server listening: mode=%s agent_mtls=https://%s admin_local=%s://%s db=%s\n",
		modeDesc, *agentListen, adminScheme, *adminListen, *dbPath)
	return cp.Start(ctx)
}

func resolveAdminToken(tokenFile, tokenFlag string) (string, error) {
	if strings.TrimSpace(tokenFile) != "" {
		return readTokenFileSecure(strings.TrimSpace(tokenFile))
	}
	if envTok := strings.TrimSpace(os.Getenv("VAUBAN_ADMIN_TOKEN")); envTok != "" {
		return envTok, nil
	}
	if strings.TrimSpace(tokenFlag) != "" {
		return strings.TrimSpace(tokenFlag), nil
	}
	return "", server.ErrMissingAdminToken
}

func readTokenFileSecure(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat admin token file %q: %w", path, err)
	}
	if (info.Mode().Perm() & 0o077) != 0 {
		// Note: on Windows Perm() is synthesized as 0666/0444; server.LoadSecretTokenFile gates on runtime.GOOS.
		return server.LoadSecretTokenFile(path)
	}
	return server.LoadSecretTokenFile(path)
}

func loadAdminEd25519PrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat admin Ed25519 private key %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("admin Ed25519 private key %q is not a regular file", path)
	}
	if runtime.GOOS != "windows" && (info.Mode().Perm()&0o077) != 0 {
		return nil, fmt.Errorf("admin Ed25519 private key %q has insecure mode %04o (expected 0600 or 0400)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read admin Ed25519 private key %q: %w", path, err)
	}
	priv, err := crypto.ParseEd25519PrivateKeyPEM(raw)
	if err != nil {
		return nil, fmt.Errorf("parse admin Ed25519 private key %q: %w", path, err)
	}
	return priv, nil
}

func loadCertPoolFromFile(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate %q: %w", path, err)
	}
	return parseCertPoolFromPEM(raw, path)
}

func parseCertPoolFromPEM(raw []byte, path string) (*x509.CertPool, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("CA file %q does not contain a valid CERTIFICATE PEM block", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}
