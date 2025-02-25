package hcrypto

import (
	"encoding/binary"
	"errors"
	"runtime"

	"crypto/rand"
	"time"

	"golang.org/x/crypto/sha3"
)

// constantTimeConcat concatenates slices a and b, verifying the overall length.
func constantTimeConcat(a, b []byte, expectedLen int) ([]byte, error) {
	if len(a)+len(b) != expectedLen {
		return nil, errors.New("constantTimeConcat: invalid share sizes")
	}
	result := make([]byte, expectedLen)
	copy(result[:len(a)], a)
	copy(result[len(a):], b)
	return result, nil
}

// secureZero overwrites a byte slice with zeros.
func secureZero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// checkEntropy mixes entropy from system and time, then makes a rudimentary quality check.
func checkEntropy() error {
	systemEntropy := make([]byte, 32)
	timeEntropy := make([]byte, 8)
	if _, err := rand.Read(systemEntropy); err != nil {
		return err
	}
	binary.LittleEndian.PutUint64(timeEntropy, uint64(time.Now().UnixNano()))
	shake := sha3.NewShake256()
	shake.Write(systemEntropy)
	shake.Write(timeEntropy)
	finalEntropy := make([]byte, 32)
	shake.Read(finalEntropy)
	zeroCount := 0
	for _, b := range finalEntropy {
		if b == 0 {
			zeroCount++
		}
	}
	if zeroCount > 4 {
		return errors.New("insufficient entropy: weak entropy detected")
	}
	return nil
}
