package mcp

import (
	"time"
)

// The request CLI grants its approved process group five seconds to terminate
// and removes private files afterward. Do not kill that wrapper before cleanup.
const cliTerminationGrace = 10 * time.Second
