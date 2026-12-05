package api

import _ "embed"

// OpenAPISpec contains the embedded OpenAPI 3.1 YAML specification.
//
//go:embed openapi.yaml
var OpenAPISpec []byte
