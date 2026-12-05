package crypto

import (
	"fmt"
	"strings"
)

// SecurityProfile selects the active cryptographic suite policy.
type SecurityProfile string

const (
	// ProfileHybrid enables hybrid classical+PQC defaults (X25519MLKEM768 + SecP384r1MLKEM1024, AES-256-GCM, SHA-384).
	ProfileHybrid SecurityProfile = "hybrid"
	// ProfileCNSA2 enforces strict NSA CNSA 2.0 parameters (SecP384r1MLKEM1024 / ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512).
	ProfileCNSA2 SecurityProfile = "cnsa2"
)

// IsValid reports whether p is a supported SecurityProfile.
func (p SecurityProfile) IsValid() bool {
	return p == ProfileHybrid || p == ProfileCNSA2
}

// ParseSecurityProfile normalizes and validates a profile string.
func ParseSecurityProfile(raw string) (SecurityProfile, error) {
	p := SecurityProfile(strings.ToLower(strings.TrimSpace(raw)))
	if p == "" {
		return ProfileHybrid, nil
	}
	if !p.IsValid() {
		return "", fmt.Errorf("unsupported PQC_PROFILE %q (expected hybrid or cnsa2)", raw)
	}
	return p, nil
}

// DefaultStreamSuite returns the recommended GSHR v2 suite for the profile and hash choice.
func (p SecurityProfile) DefaultStreamSuite(hashAlg string) SuiteID {
	if strings.EqualFold(strings.TrimSpace(hashAlg), "sha512") {
		return SuiteAES256GCM_HKDFSHA512
	}
	return SuiteAES256GCM_HKDFSHA384
}

// PreferredTLSGroups returns the ordered TLS 1.3 key-exchange groups targeted by this profile.
func (p SecurityProfile) PreferredTLSGroups() []string {
	if p == ProfileCNSA2 {
		return []string{"SecP384r1MLKEM1024"}
	}
	return []string{"X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"}
}

// CryptoPosture describes the active non-sensitive cryptographic configuration of the server.
type CryptoPosture struct {
	Profile            SecurityProfile `json:"profile"`
	StreamFormat       string          `json:"stream_format"`
	StreamSuite        string          `json:"stream_suite"`
	SymmetricCipher    string          `json:"symmetric_cipher"`
	HashAlgorithm      string          `json:"hash_algorithm"`
	PasswordKDF        string          `json:"password_kdf"`
	ManagedEncryption  bool            `json:"managed_encryption_enabled"`
	PreferredTLSGroups []string        `json:"preferred_tls_groups"`
	Standards          []string        `json:"standards"`
}

// BuildPosture constructs an auditable summary of active cryptographic settings.
func BuildPosture(profile SecurityProfile, hashAlg string, managedEnabled bool) CryptoPosture {
	if !profile.IsValid() {
		profile = ProfileHybrid
	}
	h := strings.ToLower(strings.TrimSpace(hashAlg))
	if h != "sha512" {
		h = "sha384"
	}
	suite := profile.DefaultStreamSuite(h)
	return CryptoPosture{
		Profile:            profile,
		StreamFormat:       "GSHR-v2",
		StreamSuite:        suite.String(),
		SymmetricCipher:    "AES-256-GCM",
		HashAlgorithm:      strings.ToUpper(h),
		PasswordKDF:        "PBKDF2-HMAC-SHA512",
		ManagedEncryption:  managedEnabled,
		PreferredTLSGroups: profile.PreferredTLSGroups(),
		Standards:          []string{"NSA CNSA 2.0", "NIST FIPS 203 (ML-KEM)", "NIST FIPS 204 (ML-DSA)", "RFC 5869 (HKDF)"},
	}
}
