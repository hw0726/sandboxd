//go:build !embedded_launcher

package runsc

// Source-only builds can run unit tests without generating a target binary.
var launcherImage []byte
