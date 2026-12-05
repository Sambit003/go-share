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

// AllUp returns the ordered, idempotent SQL migration statements.
func AllUp() []string {
	return []string{InitialSchemaUp, SHA384DigestUp}
}
