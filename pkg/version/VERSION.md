package version

import "fmt"

// GetFullVersion returns the full version string
func GetFullVersion() string {
	return fmt.Sprintf("%s v%s", Name, Version)
}

// GetDescription returns the full description
func GetDescription() string {
	return fmt.Sprintf("%s - %s", Name, Description)
}
