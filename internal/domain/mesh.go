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

// MeshTransferStatus represents the lifecycle state of a durable peer transfer job.
type MeshTransferStatus string

const (
	TransferStatusPending    MeshTransferStatus = "pending"
	TransferStatusInProgress MeshTransferStatus = "in_progress"
	TransferStatusCompleted  MeshTransferStatus = "completed"
	TransferStatusFailed     MeshTransferStatus = "failed"
	TransferStatusCancelled  MeshTransferStatus = "cancelled"
)

// MeshTransferJob persists an outbound encrypted peer file transfer across offline windows and restarts.
type MeshTransferJob struct {
	ID           string             `json:"id"`
	OwnerID      string             `json:"owner_id"`
	FileID       string             `json:"file_id"`
	FileName     string             `json:"file_name,omitempty"`
	FileSHA384   string             `json:"file_sha384,omitempty"`
	TargetNodeID string             `json:"target_node_id"`
	Status       MeshTransferStatus `json:"status"`
	Attempts     int                `json:"attempts"`
	NextRetryAt  time.Time          `json:"next_retry_at"`
	LastError    string             `json:"last_error,omitempty"`
	CreatedAt    time.Time          `json:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
}
