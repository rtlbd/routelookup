// Package docs embeds the OpenAPI document so the server can serve it.
package docs

import _ "embed"

// OpenAPI is the OpenAPI document served at /openapi.yaml.
//
//go:embed openapi.yaml
var OpenAPI []byte
