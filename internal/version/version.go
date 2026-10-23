// Package version records build metadata. GoReleaser injects the
// variables via -ldflags -X (see .goreleaser.yml); local builds keep
// the dev defaults.
package version

import "fmt"

var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

// String returns the version, with commit and build date when known.
func String() string {
	s := Version
	if Commit != "" {
		s += " (" + Commit
		if Date != "" {
			s += ", " + Date
		}
		s += ")"
	}
	return fmt.Sprintf("xport-relay %s", s)
}
