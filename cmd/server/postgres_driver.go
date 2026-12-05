//go:build postgres

package main

import (
	// Register the pgx/v5 database/sql driver ("pgx") when built with -tags postgres.
	_ "github.com/jackc/pgx/v5/stdlib"
)
