// Package version holds build metadata, set via -ldflags.
package version

// Set with: -ldflags "-X github.com/rtlbd/routelookup/internal/version.Version=v1.0.0"
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// UserAgent is sent to providers and probed hosts.
func UserAgent() string {
	return "RouteLookup/" + Version + " (+https://github.com/rtlbd/routelookup)"
}
