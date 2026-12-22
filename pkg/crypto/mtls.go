package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
)

var (
	ErrInvalidTLSConfig   = errors.New("crypto: invalid mTLS configuration parameters")
	ErrTLSVersionMismatch = errors.New("crypto: negotiated TLS version must be TLS 1.3")
	ErrMissingPeerCert    = errors.New("crypto: peer did not present a verified X.509 certificate")
)

// BuildServerTLSConfig constructs a strict TLS 1.3 mTLS server configuration enforcing
// tls.RequireAndVerifyClientCert against caPool and verifying that the server certificate
// itself has OU=server.
func BuildServerTLSConfig(caPool *x509.CertPool, serverCert tls.Certificate, allowedClientRoles ...CertRole) (*tls.Config, error) {
	return BuildServerTLSConfigWithRevocation(caPool, serverCert, nil, allowedClientRoles...)
}

// BuildServerTLSConfigWithRevocation constructs a strict TLS 1.3 mTLS server configuration
// with an optional certificate revocation callback invoked on the verified leaf client certificate
// during the TLS handshake.
func BuildServerTLSConfigWithRevocation(
	caPool *x509.CertPool,
	serverCert tls.Certificate,
	isRevoked func(*x509.Certificate) bool,
	allowedClientRoles ...CertRole,
) (*tls.Config, error) {
	if caPool == nil {
		return nil, fmt.Errorf("%w: nil CA certificate pool", ErrInvalidTLSConfig)
	}
	leaf, err := parseLeafCertificate(&serverCert)
	if err != nil {
		return nil, err
	}
	if _, err := AuthorizeCertRole(leaf, RoleServer); err != nil {
		return nil, fmt.Errorf("%w: server certificate role invalid: %w", ErrInvalidTLSConfig, err)
	}

	permitted := []CertRole{RoleStarfort, RoleSapper}
	if len(allowedClientRoles) > 0 {
		for _, r := range allowedClientRoles {
			if !r.IsClientRole() {
				return nil, fmt.Errorf("%w: %q is not a valid client certificate role", ErrInvalidTLSConfig, r)
			}
		}
		permitted = slices.Clone(allowedClientRoles)
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		Certificates: []tls.Certificate{serverCert},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 {
				return ErrTLSVersionMismatch
			}
			if len(cs.PeerCertificates) == 0 {
				return ErrMissingPeerCert
			}
			peerLeaf := cs.PeerCertificates[0]
			if _, err := AuthorizeCertRole(peerLeaf, permitted...); err != nil {
				return err
			}
			if isRevoked != nil && isRevoked(peerLeaf) {
				return ErrCertificateRevoked
			}
			return nil
		},
	}, nil
}

// BuildClientTLSConfig constructs a strict TLS 1.3 mTLS client configuration for
// starfort or sapper agents using a static client certificate.
func BuildClientTLSConfig(caPool *x509.CertPool, clientCert tls.Certificate, serverName string) (*tls.Config, error) {
	c := clientCert
	return BuildDynamicClientTLSConfig(caPool, func() (*tls.Certificate, error) {
		return &c, nil
	}, serverName)
}

// BuildDynamicClientTLSConfig constructs a strict TLS 1.3 mTLS client configuration that
// invokes getCert on each handshake via GetClientCertificate, allowing agents to hot-reload
// renewed short-lived certificates without restarting.
func BuildDynamicClientTLSConfig(
	caPool *x509.CertPool,
	getCert func() (*tls.Certificate, error),
	serverName string,
) (*tls.Config, error) {
	if caPool == nil {
		return nil, fmt.Errorf("%w: nil CA certificate pool", ErrInvalidTLSConfig)
	}
	if serverName == "" {
		return nil, fmt.Errorf("%w: serverName is required for strict hostname verification", ErrInvalidTLSConfig)
	}
	if getCert == nil {
		return nil, fmt.Errorf("%w: nil getCert callback", ErrInvalidTLSConfig)
	}
	initialCert, err := getCert()
	if err != nil {
		return nil, err
	}
	leaf, err := parseLeafCertificate(initialCert)
	if err != nil {
		return nil, err
	}
	if _, err := AuthorizeCertRole(leaf, RoleStarfort, RoleSapper); err != nil {
		return nil, fmt.Errorf("%w: client certificate role invalid: %w", ErrInvalidTLSConfig, err)
	}

	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		RootCAs:    caPool,
		ServerName: serverName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := getCert()
			if err != nil {
				return nil, err
			}
			l, err := parseLeafCertificate(cert)
			if err != nil {
				return nil, err
			}
			if _, err := AuthorizeCertRole(l, RoleStarfort, RoleSapper); err != nil {
				return nil, err
			}
			return cert, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 {
				return ErrTLSVersionMismatch
			}
			if len(cs.PeerCertificates) == 0 {
				return ErrMissingPeerCert
			}
			_, err := AuthorizeCertRole(cs.PeerCertificates[0], RoleServer)
			return err
		},
	}, nil
}

// ExtractClientRoleFromTLS extracts and validates the authenticated peer client CertRole
// from an established mTLS ConnectionState (e.g., http.Request.TLS in vauban-server middleware).
func ExtractClientRoleFromTLS(state *tls.ConnectionState) (CertRole, error) {
	if state == nil || state.Version != tls.VersionTLS13 {
		return "", ErrTLSVersionMismatch
	}
	if len(state.PeerCertificates) == 0 {
		return "", ErrMissingPeerCert
	}
	return AuthorizeCertRole(state.PeerCertificates[0], RoleStarfort, RoleSapper)
}

func parseLeafCertificate(cert *tls.Certificate) (*x509.Certificate, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("%w: empty tls.Certificate", ErrInvalidTLSConfig)
	}
	if cert.Leaf != nil {
		return cert.Leaf, nil
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("%w: parse leaf certificate: %v", ErrInvalidTLSConfig, err)
	}
	cert.Leaf = leaf
	return leaf, nil
}
