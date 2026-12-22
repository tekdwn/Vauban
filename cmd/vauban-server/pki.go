package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/tekdwn/Vauban/pkg/crypto"
)

func runPKI(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printPKIUsage(stderr)
		return errors.New("missing pki action (expected bootstrap, ca, issue, or keygen)")
	}

	switch args[0] {
	case "bootstrap":
		return runPKIBootstrap(args[1:], stdout, stderr)
	case "ca":
		return runPKICA(args[1:], stdout, stderr)
	case "issue":
		return runPKIIssue(args[1:], stdout, stderr)
	case "keygen":
		return runPKIKeygen(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printPKIUsage(stdout)
		return nil
	default:
		printPKIUsage(stderr)
		return fmt.Errorf("unknown pki action %q", args[0])
	}
}

func printPKIUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  vauban-server pki bootstrap -out-dir ./pki [-server-cn vauban-server.internal] [-server-dns localhost,vauban-server.internal] [-server-ips 127.0.0.1]
  vauban-server pki ca        -cert ca.crt -key ca.key [-cn "Vauban Internal Root CA"] [-ttl 43800h]
  vauban-server pki issue     -ca-cert ca.crt -ca-key ca.key -role <server|role:starfort|role:sapper> -cn <name> -cert out.crt -key out.key [-dns ...] [-ips ...] [-ttl 24h]
  vauban-server pki keygen    -pub admin_ed25519.pub -key admin_ed25519.key`)
}

func runPKIBootstrap(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-server pki bootstrap", flag.ContinueOnError)
	fs.SetOutput(stderr)

	outDir := fs.String("out-dir", "./pki", "Directory to write bootstrapped CA, server cert, and admin Ed25519 keys")
	caCN := fs.String("ca-cn", "Vauban Internal Root CA", "CommonName for the Root CA")
	serverCN := fs.String("server-cn", "vauban-server.internal", "CommonName for vauban-server leaf certificate")
	serverDNS := fs.String("server-dns", "localhost,vauban-server.internal", "Comma-separated DNS SANs for vauban-server")
	serverIPs := fs.String("server-ips", "127.0.0.1", "Comma-separated IP SANs for vauban-server")
	leafTTL := fs.Duration("leaf-ttl", crypto.DefaultLeafValidity, "Validity duration for issued leaf certificates")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	ca, err := crypto.NewRootCA(*caCN, crypto.DefaultRootCAValidity)
	if err != nil {
		return err
	}
	caKeyPEM, err := ca.KeyPEM()
	if err != nil {
		return err
	}
	caCertPath := filepath.Join(*outDir, "ca.crt")
	caKeyPath := filepath.Join(*outDir, "ca.key")
	if err := writeFileSecure(caCertPath, ca.CertPEM(), 0o644); err != nil {
		return err
	}
	if err := writeFileSecure(caKeyPath, caKeyPEM, 0o600); err != nil {
		return err
	}

	dnsNames := splitCSV(*serverDNS)
	ips, err := parseIPCSV(*serverIPs)
	if err != nil {
		return err
	}
	srvCert, err := ca.IssueCertificate(crypto.IssueCertOptions{
		CommonName:  *serverCN,
		Role:        crypto.RoleServer,
		Validity:    *leafTTL,
		DNSNames:    dnsNames,
		IPAddresses: ips,
	})
	if err != nil {
		return err
	}
	srvCertPath := filepath.Join(*outDir, "server.crt")
	srvKeyPath := filepath.Join(*outDir, "server.key")
	if err := writeFileSecure(srvCertPath, srvCert.CertPEM, 0o644); err != nil {
		return err
	}
	if err := writeFileSecure(srvKeyPath, srvCert.KeyPEM, 0o600); err != nil {
		return err
	}

	pub, priv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		return err
	}
	pubPEM, err := crypto.EncodeEd25519PublicKeyPEM(pub)
	if err != nil {
		return err
	}
	privPEM, err := crypto.EncodeEd25519PrivateKeyPEM(priv)
	if err != nil {
		return err
	}
	pubPath := filepath.Join(*outDir, "admin_ed25519.pub")
	privPath := filepath.Join(*outDir, "admin_ed25519.key")
	if err := writeFileSecure(pubPath, pubPEM, 0o644); err != nil {
		return err
	}
	if err := writeFileSecure(privPath, privPEM, 0o600); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Bootstrapped Vauban PKI in %s:\n", *outDir)
	fmt.Fprintf(stdout, "  Root CA:              %s (key: %s)\n", caCertPath, caKeyPath)
	fmt.Fprintf(stdout, "  Server Cert (TLS1.3): %s (key: %s)\n", srvCertPath, srvKeyPath)
	fmt.Fprintf(stdout, "  Admin Ed25519 Pub:    %s\n", pubPath)
	fmt.Fprintf(stdout, "  Admin Ed25519 Key:    %s (MOVE OFFLINE; never store on vauban-server!)\n", privPath)
	return nil
}

func runPKICA(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-server pki ca", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cn := fs.String("cn", "Vauban Internal Root CA", "Root CA CommonName")
	ttl := fs.Duration("ttl", crypto.DefaultRootCAValidity, "Root CA validity duration")
	certOut := fs.String("cert", "ca.crt", "Output path for Root CA PEM certificate")
	keyOut := fs.String("key", "ca.key", "Output path for Root CA PEM private key")

	if err := fs.Parse(args); err != nil {
		return err
	}
	ca, err := crypto.NewRootCA(*cn, *ttl)
	if err != nil {
		return err
	}
	keyPEM, err := ca.KeyPEM()
	if err != nil {
		return err
	}
	if err := writeFileSecure(*certOut, ca.CertPEM(), 0o644); err != nil {
		return err
	}
	if err := writeFileSecure(*keyOut, keyPEM, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Generated Root CA: cert=%s key=%s\n", *certOut, *keyOut)
	return nil
}

func runPKIIssue(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-server pki issue", flag.ContinueOnError)
	fs.SetOutput(stderr)

	caCertPath := fs.String("ca-cert", "", "Path to Root CA PEM certificate")
	caKeyPath := fs.String("ca-key", "", "Path to Root CA PEM private key")
	roleStr := fs.String("role", "", "Certificate role: server, role:starfort (or starfort), role:sapper (or sapper)")
	cn := fs.String("cn", "", "Certificate CommonName (agent ID or server hostname)")
	ttl := fs.Duration("ttl", crypto.DefaultLeafValidity, "Short-lived certificate validity (max 168h)")
	dnsCSV := fs.String("dns", "", "Comma-separated DNS SANs (required for server if -ips unset)")
	ipCSV := fs.String("ips", "", "Comma-separated IP SANs")
	certOut := fs.String("cert", "", "Output path for issued PEM certificate")
	keyOut := fs.String("key", "", "Output path for issued PEM private key")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *caCertPath == "" || *caKeyPath == "" || *roleStr == "" || *cn == "" || *certOut == "" || *keyOut == "" {
		return errors.New("-ca-cert, -ca-key, -role, -cn, -cert, and -key are all required")
	}

	caCertPEM, err := os.ReadFile(*caCertPath)
	if err != nil {
		return fmt.Errorf("read CA cert: %w", err)
	}
	caKeyPEM, err := os.ReadFile(*caKeyPath)
	if err != nil {
		return fmt.Errorf("read CA key: %w", err)
	}
	ca, err := crypto.LoadCA(caCertPEM, caKeyPEM)
	if err != nil {
		return err
	}

	role := normalizeRoleFlag(*roleStr)
	ips, err := parseIPCSV(*ipCSV)
	if err != nil {
		return err
	}

	issued, err := ca.IssueCertificate(crypto.IssueCertOptions{
		CommonName:  *cn,
		Role:        role,
		Validity:    *ttl,
		DNSNames:    splitCSV(*dnsCSV),
		IPAddresses: ips,
	})
	if err != nil {
		return err
	}

	if err := writeFileSecure(*certOut, issued.CertPEM, 0o644); err != nil {
		return err
	}
	if err := writeFileSecure(*keyOut, issued.KeyPEM, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Issued %s certificate for %q: cert=%s key=%s\n", role, *cn, *certOut, *keyOut)
	return nil
}

func runPKIKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-server pki keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)

	pubOut := fs.String("pub", "admin_ed25519.pub", "Output path for Ed25519 public key PEM")
	keyOut := fs.String("key", "admin_ed25519.key", "Output path for offline Ed25519 private signing key PEM")

	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, priv, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		return err
	}
	pubPEM, err := crypto.EncodeEd25519PublicKeyPEM(pub)
	if err != nil {
		return err
	}
	privPEM, err := crypto.EncodeEd25519PrivateKeyPEM(priv)
	if err != nil {
		return err
	}
	if err := writeFileSecure(*pubOut, pubPEM, 0o644); err != nil {
		return err
	}
	if err := writeFileSecure(*keyOut, privPEM, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Generated offline admin Ed25519 keypair: pub=%s key=%s\n", *pubOut, *keyOut)
	return nil
}

func normalizeRoleFlag(raw string) crypto.CertRole {
	switch strings.TrimSpace(raw) {
	case "starfort":
		return crypto.RoleStarfort
	case "sapper":
		return crypto.RoleSapper
	default:
		return crypto.CertRole(strings.TrimSpace(raw))
	}
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseIPCSV(s string) ([]net.IP, error) {
	tokens := splitCSV(s)
	var ips []net.IP
	for _, tok := range tokens {
		ip := net.ParseIP(tok)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP address %q", tok)
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

func writeFileSecure(path string, data []byte, perm os.FileMode) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, perm)
}
