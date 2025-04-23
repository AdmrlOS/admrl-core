package hcrypto

import (
	"runtime"
)

// secureZero overwrites a byte slice with zeros.
func secureZero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
