package migrations

import _ "embed"

// InitialSchemaUp contains the idempotent PostgreSQL DDL for creating all go-share tables.
//
//go:embed 001_initial_schema.up.sql
var InitialSchemaUp string

// SHA384DigestUp adds the SHA-384 digest column for existing databases.
//
//go:embed 002_sha384_digest.up.sql
var SHA384DigestUp string

// PQCKeysUp adds user PQC public keys and per-recipient DEK envelopes.
//
//go:embed 003_pqc_keys.up.sql
var PQCKeysUp string

// MeshPeersUp adds trusted paired LAN mesh peer storage.
//
//go:embed 004_mesh_peers.up.sql
var MeshPeersUp string

// MeshCatalogUp adds multi-node origin, replica, and sync policy columns to files.
//
//go:embed 005_mesh_catalog.up.sql
var MeshCatalogUp string

// MeshTransfersUp adds durable offline-resilient peer transfer job queue storage.
//
//go:embed 006_mesh_transfers.up.sql
var MeshTransfersUp string

// FolderPathsUp adds relative folder hierarchy paths to files.
//
//go:embed 007_folder_paths.up.sql
var FolderPathsUp string

// TrashAndVersionsUp adds file versioning and soft-delete trash columns to files.
//
//go:embed 008_trash_and_versions.up.sql
var TrashAndVersionsUp string

// UserRolesUp adds user role columns and promotes the earliest existing user to admin.
//
//go:embed 009_user_roles.up.sql
var UserRolesUp string

// ShareLinkEncryptedTokenUp adds encrypted token storage for owner-only share link re-copying.
//
//go:embed 010_share_link_encrypted_token.up.sql
var ShareLinkEncryptedTokenUp string

// AllUp returns the ordered, idempotent SQL migration statements.
func AllUp() []string {
	return []string{
		InitialSchemaUp,
		SHA384DigestUp,
		PQCKeysUp,
		MeshPeersUp,
		MeshCatalogUp,
		MeshTransfersUp,
		FolderPathsUp,
		TrashAndVersionsUp,
		UserRolesUp,
		ShareLinkEncryptedTokenUp,
	}
}
