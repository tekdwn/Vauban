package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/tekdwn/Vauban/pkg/crypto"
)

const (
	defaultServerLeafTTL       = 24 * time.Hour
	serverCertRenewCheckPeriod = 15 * time.Minute
)

// serverCertManager holds vauban-server's active TLS leaf certificate and optionally
// auto-renews it via the Intermediate Issuing CA (both on startup if already expired or
// nearing expiry, and periodically in the background) with atomic on-disk persistence.
type serverCertManager struct {
	mu        sync.RWMutex
	active    tls.Certificate
	certPath  string
	keyPath   string
	issuingCA *crypto.InternalCA
	leafTTL   time.Duration
	nowFn     func() time.Time
	logOut    io.Writer
}

func newServerCertManager(
	initial tls.Certificate,
	certPath, keyPath string,
	issuingCA *crypto.InternalCA,
	leafTTL time.Duration,
	nowFn func() time.Time,
	logOut io.Writer,
) (*serverCertManager, error) {
	if initial.Leaf == nil && len(initial.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(initial.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse server leaf certificate: %w", err)
		}
		initial.Leaf = leaf
	}
	if leafTTL <= 0 {
		leafTTL = defaultServerLeafTTL
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if logOut == nil {
		logOut = io.Discard
	}
	return &serverCertManager{
		active:    initial,
		certPath:  certPath,
		keyPath:   keyPath,
		issuingCA: issuingCA,
		leafTTL:   leafTTL,
		nowFn:     nowFn,
		logOut:    logOut,
	}, nil
}

// GetCertificate implements tls.Config.GetCertificate so renewed server leaf certs
// take effect on new handshakes without restarting vauban-server.
func (m *serverCertManager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	cert := m.active
	m.mu.RUnlock()
	return &cert, nil
}

// MaybeRenew checks whether the active server leaf certificate is expired or within the
// final third of its lifetime and, when an Intermediate Issuing CA is configured, issues
// a replacement preserving CN, DNS SANs, IP SANs, and OU=role:server.
func (m *serverCertManager) MaybeRenew() (bool, error) {
	if m.issuingCA == nil {
		return false, nil
	}
	m.mu.RLock()
	leaf := m.active.Leaf
	m.mu.RUnlock()
	if leaf == nil {
		return false, nil
	}

	now := m.nowFn().UTC()
	total := leaf.NotAfter.Sub(leaf.NotBefore)
	remaining := leaf.NotAfter.Sub(now)
	if total > 0 && remaining > total/3 {
		return false, nil
	}

	issued, err := m.issuingCA.IssueCertificate(crypto.IssueCertOptions{
		CommonName:  leaf.Subject.CommonName,
		Role:        crypto.RoleServer,
		DNSNames:    leaf.DNSNames,
		IPAddresses: leaf.IPAddresses,
		Validity:    m.leafTTL,
	})
	if err != nil {
		return false, fmt.Errorf("auto-renew server certificate: %w", err)
	}
	newTLSCert, err := tls.X509KeyPair(issued.CertPEM, issued.KeyPEM)
	if err != nil {
		return false, fmt.Errorf("parse renewed server keypair: %w", err)
	}
	newLeaf, err := x509.ParseCertificate(newTLSCert.Certificate[0])
	if err != nil {
		return false, fmt.Errorf("parse renewed server leaf certificate: %w", err)
	}
	newTLSCert.Leaf = newLeaf

	m.mu.Lock()
	m.active = newTLSCert
	m.mu.Unlock()

	if err := atomicReplaceServerFile(m.keyPath, issued.KeyPEM, 0o600); err != nil {
		fmt.Fprintf(m.logOut, "vauban-server warning: failed to persist renewed server key %s: %v\n", m.keyPath, err)
	}
	if err := atomicReplaceServerFile(m.certPath, issued.CertPEM, 0o644); err != nil {
		fmt.Fprintf(m.logOut, "vauban-server warning: failed to persist renewed server cert %s: %v\n", m.certPath, err)
	}
	fmt.Fprintf(m.logOut, "vauban-server renewed TLS leaf certificate (cn=%s serial=%s expires=%s)\n",
		newLeaf.Subject.CommonName, crypto.CertificateSerialHex(newLeaf), newLeaf.NotAfter.UTC().Format(time.RFC3339))
	return true, nil
}

func atomicReplaceServerFile(path string, data []byte, perm os.FileMode) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	tmp := path + ".renew.tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	_ = os.Chmod(tmp, perm)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
