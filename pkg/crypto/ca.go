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
	DefaultRootCAValidity         = 5 * 365 * 24 * time.Hour
	DefaultIntermediateCAValidity = 90 * 24 * time.Hour
	MaxIntermediateCAValidity     = 365 * 24 * time.Hour
	DefaultLeafValidity           = 24 * time.Hour
	MaxLeafValidity               = 7 * 24 * time.Hour
)

// Sentinel errors returned by CA, mTLS, and certificate role checks.
var (
	ErrInvalidCertRole      = errors.New("crypto: unrecognized certificate OrganizationalUnit role")
	ErrMissingCertRole      = errors.New("crypto: certificate missing OrganizationalUnit role")
	ErrConflictingCertRoles = errors.New("crypto: certificate contains multiple OrganizationalUnit values")
	ErrUnauthorizedCertRole = errors.New("crypto: certificate role is not authorized for this connection")
	ErrCertificateRevoked   = errors.New("crypto: certificate serial has been revoked")
	ErrExcessiveCertTTL     = errors.New("crypto: leaf certificate validity exceeds maximum short-lived TTL")
	ErrInvalidCertOptions   = errors.New("crypto: invalid certificate issuance options")
	ErrInvalidCA            = errors.New("crypto: invalid CA certificate or private key")
)

// CertificateSerialHex returns the lowercase canonical hexadecimal representation of cert's SerialNumber.
func CertificateSerialHex(cert *x509.Certificate) string {
	if cert == nil || cert.SerialNumber == nil {
		return ""
	}
	return fmt.Sprintf("%x", cert.SerialNumber)
}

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
		MaxPathLen:            1,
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

// IssueIntermediateCA mints a time-bounded Intermediate Issuing CA signed by this Root CA
// with MaxPathLen=0 (so the intermediate can issue leaf certs only, never sub-CAs).
// Operators keep the Root CA private key offline and deploy only the Intermediate Issuing CA
// on vauban-server for automated mTLS leaf renewal.
func (ca *InternalCA) IssueIntermediateCA(commonName string, validity time.Duration) (*InternalCA, []byte, []byte, error) {
	if ca == nil || ca.cert == nil || ca.privKey == nil || !ca.cert.IsCA {
		return nil, nil, nil, ErrInvalidCA
	}
	if commonName == "" {
		return nil, nil, nil, fmt.Errorf("%w: intermediate CommonName is required", ErrInvalidCA)
	}
	if validity <= 0 {
		validity = DefaultIntermediateCAValidity
	}
	if validity > MaxIntermediateCAValidity {
		return nil, nil, nil, fmt.Errorf("%w: intermediate validity %s exceeds %s", ErrInvalidCertOptions, validity, MaxIntermediateCAValidity)
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("crypto: generate intermediate ECDSA P-256 key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, nil, err
	}
	ski, err := subjectKeyID(&interKey.PublicKey)
	if err != nil {
		return nil, nil, nil, err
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
		AuthorityKeyId:        ca.cert.SubjectKeyId,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &interKey.PublicKey, ca.privKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("crypto: sign intermediate CA: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("crypto: parse intermediate CA: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	interCA := &InternalCA{
		cert:    parsed,
		privKey: interKey,
		certPEM: certPEM,
	}
	keyPEM, err := interCA.KeyPEM()
	if err != nil {
		return nil, nil, nil, err
	}
	return interCA, certPEM, keyPEM, nil
}

// GenerateClientCSR creates a fresh ECDSA P-256 private key and PEM-encoded PKCS#10
// Certificate Signing Request for automated mTLS client certificate renewal.
func GenerateClientCSR(commonName string, role CertRole) ([]byte, []byte, error) {
	if commonName == "" || !role.IsClientRole() {
		return nil, nil, ErrInvalidCertOptions
	}
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: generate renewal ECDSA P-256 key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:         commonName,
			Organization:       []string{"Vauban"},
			OrganizationalUnit: []string{string(role)},
		},
	}, privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: create CSR: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: marshal renewal key: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return csrPEM, keyPEM, nil
}

// RenewClientCSR verifies proof-of-possession on csrPEM and issues a short-lived ECDSA P-256
// client certificate strictly bound to authenticatedCN and authenticatedRole (ignoring any
// Subject, OU, or SAN claims inside the untrusted CSR).
func (ca *InternalCA) RenewClientCSR(
	csrPEM []byte,
	authenticatedCN string,
	authenticatedRole CertRole,
	validity time.Duration,
) ([]byte, *x509.Certificate, error) {
	if ca == nil || ca.cert == nil || ca.privKey == nil {
		return nil, nil, ErrInvalidCA
	}
	if authenticatedCN == "" || !authenticatedRole.IsClientRole() {
		return nil, nil, ErrInvalidCertOptions
	}
	if validity == 0 {
		validity = DefaultLeafValidity
	}
	if validity < 0 || validity > MaxLeafValidity {
		return nil, nil, ErrExcessiveCertTTL
	}

	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, nil, fmt.Errorf("%w: malformed CERTIFICATE REQUEST PEM", ErrInvalidCertOptions)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: parse CSR: %v", ErrInvalidCertOptions, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("%w: CSR signature invalid: %v", ErrInvalidCertOptions, err)
	}
	ecdsaPub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || ecdsaPub.Curve != elliptic.P256() {
		return nil, nil, fmt.Errorf("%w: CSR public key must be ECDSA P-256", ErrInvalidCertOptions)
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(ecdsaPub)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         authenticatedCN,
			Organization:       []string{"Vauban"},
			OrganizationalUnit: []string{string(authenticatedRole)},
		},
		NotBefore:             now.Add(-30 * time.Second),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.cert.SubjectKeyId,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, ecdsaPub, ca.privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: sign renewed client certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: parse renewed client certificate: %w", err)
	}

	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	// If ca is an Intermediate Issuing CA (not self-signed), bundle its certificate in the
	// chain so peers pinned strictly to the offline Root CA verify the full chain seamlessly.
	if string(ca.cert.RawIssuer) != string(ca.cert.RawSubject) {
		chainPEM = append(chainPEM, ca.certPEM...)
	}
	return chainPEM, parsed, nil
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

	leafCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if string(ca.cert.RawIssuer) != string(ca.cert.RawSubject) {
		leafCertPEM = append(leafCertPEM, ca.certPEM...)
	}

	return &IssuedCertificate{
		Certificate: parsed,
		PrivateKey:  leafKey,
		CertPEM:     leafCertPEM,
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
