package board

import (
	"context"
	"crypto/ed25519"

	"github.com/qdynamicsco/admrl-core/api/updates"
)

// WriteSlotsCompleteWith is writeSlotsComplete, the seam that opens each slot.
func WriteSlotsCompleteWith(ctx context.Context, layout Layout, files *SlotSet, open func(LayoutEntry) Slot) error {
	return writeSlotsComplete(ctx, layout, files, open)
}

// VerifyDispatchTuple is verifyDispatchTuple.
func VerifyDispatchTuple(t *updates.BoardDispatchTuple, b *updates.BoardArtifact, keys map[string]ed25519.PublicKey) error {
	return verifyDispatchTuple(t, b, keys)
}
