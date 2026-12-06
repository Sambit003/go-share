package domain

import "time"

// TrustedPeer represents a cryptographically paired Go-Share LAN node.
type TrustedPeer struct {
	NodeID            string    `json:"node_id"`
	Name              string    `json:"name"`
	Hostname          string    `json:"hostname"`
	OS                string    `json:"os"`
	Arch              string    `json:"arch"`
	BaseURLs          []string  `json:"base_urls"`
	SigningAlgorithm  string    `json:"signing_algorithm"` // e.g. "ML-DSA-87"
	SigningPublicKey  []byte    `json:"signing_public_key"`
	FingerprintSHA384 string    `json:"fingerprint_sha384"`
	CACertPEM         []byte    `json:"ca_cert_pem,omitempty"`
	PairedAt          time.Time `json:"paired_at"`
}

// Clone returns a deep copy of TrustedPeer.
func (p TrustedPeer) Clone() TrustedPeer {
	if p.BaseURLs != nil {
		p.BaseURLs = append([]string(nil), p.BaseURLs...)
	}
	if p.SigningPublicKey != nil {
		p.SigningPublicKey = append([]byte(nil), p.SigningPublicKey...)
	}
	if p.CACertPEM != nil {
		p.CACertPEM = append([]byte(nil), p.CACertPEM...)
	}
	return p
}
