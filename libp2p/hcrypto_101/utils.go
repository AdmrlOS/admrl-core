package hcrypto_101

import (
	"runtime"
)

// secureZero overwrites a byte slice with zeros.
// Compiler barriers are used to ensure this isn't optimized away.
func secureZero(b []byte) {
	// Check for nil/empty to avoid unnecessary loop setup
	if len(b) == 0 {
		return
	}
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
