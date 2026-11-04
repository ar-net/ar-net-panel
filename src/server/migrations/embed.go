// Package migrations embeds goose SQL migrations into the server binary.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
