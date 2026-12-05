package migrations

import _ "embed"

// InitialSchemaUp contains the idempotent PostgreSQL DDL for creating all go-share tables.
//
//go:embed 001_initial_schema.up.sql
var InitialSchemaUp string
