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
	case "intermediate":
		return runPKIIntermediate(args[1:], stdout, stderr)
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
  vauban-server pki bootstrap    -out-dir ./pki [-with-admin-key] [-force] [-server-cn vauban-server.internal] [-server-dns ...] [-server-ips ...]
  vauban-server pki ca           -cert ca.crt -key ca.key [-cn "Vauban Internal Root CA"] [-ttl 43800h] [-force]
  vauban-server pki intermediate -ca-cert ca.crt -ca-key ca.key -cert issuing_ca.crt -key issuing_ca.key [-ttl 2160h] [-force]
  vauban-server pki issue        -ca-cert issuing_ca.crt -ca-key issuing_ca.key -role <server|role:starfort|role:sapper> -cn <name> -cert out.crt -key out.key [-ttl 24h] [-force]`)
}

func runPKIBootstrap(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-server pki bootstrap", flag.ContinueOnError)
	fs.SetOutput(stderr)

	outDir := fs.String("out-dir", "./pki", "Directory to write bootstrapped Root CA, Intermediate Issuing CA, and server cert")
	caCN := fs.String("ca-cn", "Vauban Internal Root CA", "CommonName for the offline Root CA")
	issuingCN := fs.String("issuing-cn", "Vauban Intermediate Issuing CA", "CommonName for the Intermediate Issuing CA")
	serverCN := fs.String("server-cn", "vauban-server.internal", "CommonName for vauban-server leaf certificate")
	serverDNS := fs.String("server-dns", "localhost,vauban-server.internal", "Comma-separated DNS SANs for vauban-server")
	serverIPs := fs.String("server-ips", "127.0.0.1", "Comma-separated IP SANs for vauban-server")
	leafTTL := fs.Duration("leaf-ttl", crypto.DefaultLeafValidity, "Validity duration for issued leaf certificates")
	withAdminKey := fs.Bool("with-admin-key", false, "Also generate admin_ed25519.key locally (default false: generate on offline workstation via `vauban-ctl keygen`)")
	skipAdminKey := fs.Bool("skip-admin-key", true, "Deprecated alias (admin_ed25519.key generation is now disabled by default)")
	force := fs.Bool("force", false, "Overwrite existing certificate/key files")

	if err := fs.Parse(args); err != nil {
		return err
	}
	generateAdminKey := *withAdminKey
	_ = skipAdminKey

	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	caCertPath := filepath.Join(*outDir, "ca.crt")
	caKeyPath := filepath.Join(*outDir, "ca.key")
	issuingCertPath := filepath.Join(*outDir, "issuing_ca.crt")
	issuingKeyPath := filepath.Join(*outDir, "issuing_ca.key")
	srvCertPath := filepath.Join(*outDir, "server.crt")
	srvKeyPath := filepath.Join(*outDir, "server.key")
	pubPath := filepath.Join(*outDir, "admin_ed25519.pub")
	privPath := filepath.Join(*outDir, "admin_ed25519.key")

	if !*force {
		targets := []string{caCertPath, caKeyPath, issuingCertPath, issuingKeyPath, srvCertPath, srvKeyPath}
		if generateAdminKey {
			targets = append(targets, pubPath, privPath)
		}
		for _, p := range targets {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("refusing to overwrite existing file %q (pass -force to overwrite)", p)
			}
		}
	}

	ca, err := crypto.NewRootCA(*caCN, crypto.DefaultRootCAValidity)
	if err != nil {
		return err
	}
	caKeyPEM, err := ca.KeyPEM()
	if err != nil {
		return err
	}
	if err := writeFileSecure(caCertPath, ca.CertPEM(), 0o644, *force); err != nil {
		return err
	}
	if err := writeFileSecure(caKeyPath, caKeyPEM, 0o600, *force); err != nil {
		return err
	}

	issuingCA, issuingCertPEM, issuingKeyPEM, err := ca.IssueIntermediateCA(*issuingCN, crypto.DefaultIntermediateCAValidity)
	if err != nil {
		return err
	}
	if err := writeFileSecure(issuingCertPath, issuingCertPEM, 0o644, *force); err != nil {
		return err
	}
	if err := writeFileSecure(issuingKeyPath, issuingKeyPEM, 0o600, *force); err != nil {
		return err
	}

	dnsNames := splitCSV(*serverDNS)
	ips, err := parseIPCSV(*serverIPs)
	if err != nil {
		return err
	}
	srvCert, err := issuingCA.IssueCertificate(crypto.IssueCertOptions{
		CommonName:  *serverCN,
		Role:        crypto.RoleServer,
		Validity:    *leafTTL,
		DNSNames:    dnsNames,
		IPAddresses: ips,
	})
	if err != nil {
		return err
	}
	if err := writeFileSecure(srvCertPath, srvCert.CertPEM, 0o644, *force); err != nil {
		return err
	}
	if err := writeFileSecure(srvKeyPath, srvCert.KeyPEM, 0o600, *force); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Bootstrapped Vauban two-tier PKI in %s:\n", *outDir)
	fmt.Fprintf(stdout, "  Root CA:              %s (key: %s — MOVE OFFLINE)\n", caCertPath, caKeyPath)
	fmt.Fprintf(stdout, "  Issuing CA (90d):     %s (key: %s — for mTLS leaf renewal)\n", issuingCertPath, issuingKeyPath)
	fmt.Fprintf(stdout, "  Server Cert (TLS1.3): %s (key: %s)\n", srvCertPath, srvKeyPath)

	if generateAdminKey {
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
		if err := writeFileSecure(pubPath, pubPEM, 0o644, *force); err != nil {
			return err
		}
		if err := writeFileSecure(privPath, privPEM, 0o600, *force); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "  Admin Ed25519 Pub:    %s\n", pubPath)
		fmt.Fprintf(stdout, "  Admin Ed25519 Key:    %s (MOVE OFFLINE)\n", privPath)
	} else {
		fmt.Fprintln(stdout, "  Admin Ed25519 Key:    not generated here (run `vauban-ctl keygen` on offline admin workstation)")
	}
	return nil
}

func runPKIIntermediate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-server pki intermediate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	caCertPath := fs.String("ca-cert", "", "Path to Root CA PEM certificate")
	caKeyPath := fs.String("ca-key", "", "Path to offline Root CA PEM private key")
	cn := fs.String("cn", "Vauban Intermediate Issuing CA", "Intermediate Issuing CA CommonName")
	ttl := fs.Duration("ttl", crypto.DefaultIntermediateCAValidity, "Intermediate CA validity duration (default 2160h / 90d)")
	certOut := fs.String("cert", "issuing_ca.crt", "Output path for Intermediate Issuing CA PEM certificate")
	keyOut := fs.String("key", "issuing_ca.key", "Output path for Intermediate Issuing CA PEM private key")
	force := fs.Bool("force", false, "Overwrite existing files")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *caCertPath == "" || *caKeyPath == "" {
		return errors.New("-ca-cert and -ca-key are required")
	}
	caCertPEM, err := os.ReadFile(*caCertPath)
	if err != nil {
		return err
	}
	caKeyPEM, err := os.ReadFile(*caKeyPath)
	if err != nil {
		return err
	}
	rootCA, err := crypto.LoadCA(caCertPEM, caKeyPEM)
	if err != nil {
		return err
	}
	_, certPEM, keyPEM, err := rootCA.IssueIntermediateCA(*cn, *ttl)
	if err != nil {
		return err
	}
	if err := writeFileSecure(*certOut, certPEM, 0o644, *force); err != nil {
		return err
	}
	if err := writeFileSecure(*keyOut, keyPEM, 0o600, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Issued Intermediate Issuing CA: cert=%s key=%s\n", *certOut, *keyOut)
	return nil
}

func runPKICA(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-server pki ca", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cn := fs.String("cn", "Vauban Internal Root CA", "Root CA CommonName")
	ttl := fs.Duration("ttl", crypto.DefaultRootCAValidity, "Root CA validity duration")
	certOut := fs.String("cert", "ca.crt", "Output path for Root CA PEM certificate")
	keyOut := fs.String("key", "ca.key", "Output path for Root CA PEM private key")
	force := fs.Bool("force", false, "Overwrite existing CA files")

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
	if err := writeFileSecure(*certOut, ca.CertPEM(), 0o644, *force); err != nil {
		return err
	}
	if err := writeFileSecure(*keyOut, keyPEM, 0o600, *force); err != nil {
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
	ttl := fs.Duration("ttl", crypto.DefaultLeafValidity, "Short-lived certificate validity (max 336h)")
	dnsCSV := fs.String("dns", "", "Comma-separated DNS SANs (required for server if -ips unset)")
	ipCSV := fs.String("ips", "", "Comma-separated IP SANs")
	certOut := fs.String("cert", "", "Output path for issued PEM certificate")
	keyOut := fs.String("key", "", "Output path for issued PEM private key")
	force := fs.Bool("force", false, "Overwrite existing certificate/key files")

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

	if err := writeFileSecure(*certOut, issued.CertPEM, 0o644, *force); err != nil {
		return err
	}
	if err := writeFileSecure(*keyOut, issued.KeyPEM, 0o600, *force); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Issued %s certificate for %q (serial=%s): cert=%s key=%s\n",
		role, *cn, crypto.CertificateSerialHex(issued.Certificate), *certOut, *keyOut)
	return nil
}

func runPKIKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vauban-server pki keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)

	pubOut := fs.String("pub", "admin_ed25519.pub", "Output path for Ed25519 public key PEM")
	keyOut := fs.String("key", "admin_ed25519.key", "Output path for offline Ed25519 private signing key PEM")
	force := fs.Bool("force", false, "Overwrite existing Ed25519 key files")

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
	if err := writeFileSecure(*pubOut, pubPEM, 0o644, *force); err != nil {
		return err
	}
	if err := writeFileSecure(*keyOut, privPEM, 0o600, *force); err != nil {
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

// writeFileSecure refuses to overwrite existing files unless force is true, and always
// enforces exact file mode permissions (never inheriting pre-existing loose permissions).
func writeFileSecure(path string, data []byte, perm os.FileMode, force bool) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("refusing to overwrite existing file %q (pass -force to overwrite)", path)
			}
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return os.Chmod(path, perm)
	}

	tmpPath := path + ".tmp"
	_ = os.Remove(tmpPath)
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Chmod(path, perm)
}
