//go:build embedded_launcher

package runsc

import _ "embed"

//go:embed launcher.bin
var launcherImage []byte
