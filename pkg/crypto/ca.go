package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"time"
)

// CertRole encodes the mandatory X.509 Subject OrganizationalUnit (OU) role used
// for strict mTLS role separation across Vauban components (Invariant 2).
type CertRole string

const (
	RoleStarfort CertRole = "role:starfort"
	RoleSapper   CertRole = "role:sapper"
	RoleServer   CertRole = "server"
)

// IsValid reports whether r is one of the recognized Vauban certificate roles.
func (r CertRole) IsValid() bool {
	switch r {
	case RoleStarfort, RoleSapper, RoleServer:
		return true
	default:
		return false
	}
}

// IsClientRole reports whether r is an agent client certificate role.
func (r CertRole) IsClientRole() bool {
	return r == RoleStarfort || r == RoleSapper
}

// Short-lived certificate validity defaults and bounds.
const (
	DefaultRootCAValidity = 5 * 365 * 24 * time.Hour
	DefaultLeafValidity   = 24 * time.Hour
	MaxLeafValidity       = 7 * 24 * time.Hour
)

// Sentinel errors returned by CA, mTLS, and certificate role checks.
var (
	ErrInvalidCertRole      = errors.New("crypto: unrecognized certificate OrganizationalUnit role")
	ErrMissingCertRole      = errors.New("crypto: certificate missing OrganizationalUnit role")
	ErrConflictingCertRoles = errors.New("crypto: certificate contains multiple OrganizationalUnit values")
	ErrUnauthorizedCertRole = errors.New("crypto: certificate role is not authorized for this connection")
	ErrExcessiveCertTTL     = errors.New("crypto: leaf certificate validity exceeds maximum short-lived TTL")
	ErrInvalidCertOptions   = errors.New("crypto: invalid certificate issuance options")
	ErrInvalidCA            = errors.New("crypto: invalid CA certificate or private key")
)

// InternalCA manages an internal ECDSA P-256 Root CA capable of issuing short-lived
// role-bound server and client X.509 certificates.
type InternalCA struct {
	cert    *x509.Certificate
	privKey *ecdsa.PrivateKey
	certPEM []byte
}

// IssueCertOptions configures a short-lived leaf certificate issued by InternalCA.
type IssueCertOptions struct {
	CommonName  string
	Role        CertRole
	Validity    time.Duration
	DNSNames    []string
	IPAddresses []net.IP
	NotBefore   time.Time
}

// IssuedCertificate bundles a newly issued X.509 leaf certificate and its ECDSA P-256 private key.
type IssuedCertificate struct {
	Certificate *x509.Certificate
	PrivateKey  *ecdsa.PrivateKey
	CertPEM     []byte
	KeyPEM      []byte
}

// TLSCertificate converts the issued certificate and private key into a tls.Certificate
// with Leaf pre-populated.
func (ic *IssuedCertificate) TLSCertificate() (tls.Certificate, error) {
	if ic == nil || len(ic.CertPEM) == 0 || len(ic.KeyPEM) == 0 {
		return tls.Certificate{}, ErrInvalidCertOptions
	}
	tlsCert, err := tls.X509KeyPair(ic.CertPEM, ic.KeyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("crypto: load X509 keypair: %w", err)
	}
	if ic.Certificate != nil {
		tlsCert.Leaf = ic.Certificate
	} else if len(tlsCert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("crypto: parse leaf cert: %w", err)
		}
		tlsCert.Leaf = leaf
	}
	return tlsCert, nil
}

// NewRootCA generates a new self-signed ECDSA P-256 Root CA certificate.
func NewRootCA(commonName string, validity time.Duration) (*InternalCA, error) {
	if commonName == "" {
		return nil, fmt.Errorf("%w: commonName is required", ErrInvalidCA)
	}
	if validity <= 0 {
		validity = DefaultRootCAValidity
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate CA ECDSA P-256 key: %w", err)
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&privKey.PublicKey)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Vauban Internal PKI"},
		},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ski,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: self-sign root CA: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse root CA: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	return &InternalCA{
		cert:    parsed,
		privKey: privKey,
		certPEM: certPEM,
	}, nil
}

// LoadCA reconstructs an InternalCA from PEM-encoded Root CA certificate and ECDSA private key bytes.
func LoadCA(certPEM, keyPEM []byte) (*InternalCA, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%w: malformed CA certificate PEM", ErrInvalidCA)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCA, err)
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("%w: certificate is not a CA", ErrInvalidCA)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("%w: malformed CA private key PEM", ErrInvalidCA)
	}
	var ecdsaKey *ecdsa.PrivateKey
	if k, err := x509.ParseECPrivateKey(keyBlock.Bytes); err == nil {
		ecdsaKey = k
	} else if pkcs8Key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
		var ok bool
		ecdsaKey, ok = pkcs8Key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: private key is not ECDSA", ErrInvalidCA)
		}
	} else {
		return nil, fmt.Errorf("%w: unable to parse CA private key", ErrInvalidCA)
	}
	if ecdsaKey.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: CA private key must use P-256 curve", ErrInvalidCA)
	}

	return &InternalCA{
		cert:    cert,
		privKey: ecdsaKey,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
	}, nil
}

// Certificate returns the parsed X.509 Root CA certificate.
func (ca *InternalCA) Certificate() *x509.Certificate {
	return ca.cert
}

// CertPEM returns a copy of the PEM-encoded Root CA certificate.
func (ca *InternalCA) CertPEM() []byte {
	return slices.Clone(ca.certPEM)
}

// KeyPEM marshals the CA's ECDSA P-256 private key into PKCS#8 PEM format.
func (ca *InternalCA) KeyPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(ca.privKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal CA private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// CertPool returns a new *x509.CertPool containing this Root CA certificate.
func (ca *InternalCA) CertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

// IssueCertificate issues a short-lived ECDSA P-256 leaf X.509 certificate carrying
// the specified CertRole in Subject.OrganizationalUnit.
func (ca *InternalCA) IssueCertificate(opts IssueCertOptions) (*IssuedCertificate, error) {
	if ca == nil || ca.cert == nil || ca.privKey == nil {
		return nil, ErrInvalidCA
	}
	if opts.CommonName == "" {
		return nil, fmt.Errorf("%w: CommonName is required", ErrInvalidCertOptions)
	}
	if !opts.Role.IsValid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidCertRole, opts.Role)
	}

	validity := opts.Validity
	if validity == 0 {
		validity = DefaultLeafValidity
	}
	if validity < 0 {
		return nil, fmt.Errorf("%w: negative certificate validity", ErrInvalidCertOptions)
	}
	if validity > MaxLeafValidity {
		return nil, fmt.Errorf("%w: %s > %s", ErrExcessiveCertTTL, validity, MaxLeafValidity)
	}

	if opts.Role == RoleServer && len(opts.DNSNames) == 0 && len(opts.IPAddresses) == 0 {
		return nil, fmt.Errorf("%w: server certificate requires at least one DNSName or IPAddress SAN", ErrInvalidCertOptions)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate leaf ECDSA P-256 key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&leafKey.PublicKey)
	if err != nil {
		return nil, err
	}

	notBefore := opts.NotBefore.UTC()
	var notAfter time.Time
	if opts.NotBefore.IsZero() {
		now := time.Now().UTC()
		notBefore = now.Add(-30 * time.Second)
		notAfter = now.Add(validity)
	} else {
		notAfter = notBefore.Add(validity)
	}

	extUsage := x509.ExtKeyUsageClientAuth
	if opts.Role == RoleServer {
		extUsage = x509.ExtKeyUsageServerAuth
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         opts.CommonName,
			Organization:       []string{"Vauban"},
			OrganizationalUnit: []string{string(opts.Role)},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{extUsage},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.cert.SubjectKeyId,
		DNSNames:              slices.Clone(opts.DNSNames),
		IPAddresses:           slices.Clone(opts.IPAddresses),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.privKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: sign leaf certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse leaf certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal leaf private key: %w", err)
	}

	return &IssuedCertificate{
		Certificate: parsed,
		PrivateKey:  leafKey,
		CertPEM:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:      pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

// ExtractCertRole validates that cert encodes exactly one recognized Vauban CertRole
// in its Subject OrganizationalUnit (OU) field.
func ExtractCertRole(cert *x509.Certificate) (CertRole, error) {
	if cert == nil {
		return "", ErrMissingCertRole
	}
	ous := cert.Subject.OrganizationalUnit
	if len(ous) == 0 {
		return "", ErrMissingCertRole
	}
	if len(ous) > 1 {
		return "", fmt.Errorf("%w: %v", ErrConflictingCertRoles, ous)
	}
	role := CertRole(ous[0])
	if !role.IsValid() {
		return "", fmt.Errorf("%w: %q", ErrInvalidCertRole, ous[0])
	}
	return role, nil
}

// AuthorizeCertRole extracts the certificate's single OU role and checks that it matches
// at least one role in allowed.
func AuthorizeCertRole(cert *x509.Certificate, allowed ...CertRole) (CertRole, error) {
	role, err := ExtractCertRole(cert)
	if err != nil {
		return "", err
	}
	if slices.Contains(allowed, role) {
		return role, nil
	}
	return "", fmt.Errorf("%w: got %q, allowed %v", ErrUnauthorizedCertRole, role, allowed)
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate serial number: %w", err)
	}
	if serial.Sign() <= 0 {
		serial.Add(serial, big.NewInt(1))
	}
	return serial, nil
}

func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}
