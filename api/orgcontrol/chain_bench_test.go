package orgcontrol

import "testing"

func BenchmarkAdvance(b *testing.B) {
	f := newChainFixture(b)
	in := f.chain(b, 1, 3)
	b.Run("catch-up", func(b *testing.B) {
		for range b.N {
			if _, err := Advance(f.ks[0], in); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("current", func(b *testing.B) {
		for range b.N {
			if _, err := Advance(f.ks[2], in); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("parse", func(b *testing.B) {
		for range b.N {
			if _, err := ParseChain(in); err != nil {
				b.Fatal(err)
			}
		}
	})
}
