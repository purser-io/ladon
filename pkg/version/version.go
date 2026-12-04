// Package version - Version information for the Ladon
package version

// Version is the current version of the Ladon. It is
// overridden at build time with
// -ldflags "-X ladon/pkg/version.Version=..."
var Version = "1.0.0"

const (
	// Name is the name of the application
	Name = "ladon"

	// Description is a brief description of the application
	Description = "HuggingFace-compatible Ladon"
)
