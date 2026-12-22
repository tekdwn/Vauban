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
//
// If allowedClientRoles is omitted, both RoleStarfort and RoleSapper client certificates
// are accepted at the TLS handshake layer (while OU=server or unrecognized OUs are rejected).
// If allowedClientRoles is provided, only those specific client roles are permitted to
// complete the TLS handshake.
func BuildServerTLSConfig(caPool *x509.CertPool, serverCert tls.Certificate, allowedClientRoles ...CertRole) (*tls.Config, error) {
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
			_, err := AuthorizeCertRole(cs.PeerCertificates[0], permitted...)
			return err
		},
	}, nil
}

// BuildClientTLSConfig constructs a strict TLS 1.3 mTLS client configuration for
// starfort or sapper agents. It validates that clientCert carries a valid client role
// (role:starfort or role:sapper) and verifies during the TLS handshake that the peer
// server certificate carries OU=server.
func BuildClientTLSConfig(caPool *x509.CertPool, clientCert tls.Certificate, serverName string) (*tls.Config, error) {
	if caPool == nil {
		return nil, fmt.Errorf("%w: nil CA certificate pool", ErrInvalidTLSConfig)
	}
	if serverName == "" {
		return nil, fmt.Errorf("%w: serverName is required for strict hostname verification", ErrInvalidTLSConfig)
	}
	leaf, err := parseLeafCertificate(&clientCert)
	if err != nil {
		return nil, err
	}
	if _, err := AuthorizeCertRole(leaf, RoleStarfort, RoleSapper); err != nil {
		return nil, fmt.Errorf("%w: client certificate role invalid: %w", ErrInvalidTLSConfig, err)
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		RootCAs:      caPool,
		Certificates: []tls.Certificate{clientCert},
		ServerName:   serverName,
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
