#!/bin/sh
# Regenerates the OpenSSL SLH-DSA-SHA2-192s signing fixtures used by
# TestSignDeterministicMatchesOpenSSL. Needs OpenSSL 3.5 or newer:
#   OPENSSL=/opt/homebrew/bin/openssl ./gen-openssl-fixture.sh
# The key is a throwaway made for these fixtures; it protects nothing.
# Writes key.hex (SK.seed || SK.prf || PK.seed || PK.root), msg-empty.bin,
# msg-4k.bin and the deterministic signatures sig-empty.bin, sig-4k.bin.
set -eu
O=${OPENSSL:-openssl}
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

$O genpkey -algorithm SLH-DSA-SHA2-192s -out "$tmp/k.pem"
# The text dump lists priv (SK.seed || SK.prf || PK.seed || PK.root) then pub.
$O pkey -in "$tmp/k.pem" -text -noout |
	awk '/^priv:/{p=1;next} /^pub:/{p=0} p' | tr -d ' :\n' >key.hex
echo >>key.hex
[ "$(wc -c <key.hex)" -eq 193 ] # 192 hex digits and a newline

: >msg-empty.bin
# Fixed pseudo-random 4 KiB message (no key material involved).
i=0
while [ $i -lt 4096 ]; do
	printf '%s' "admrl slh-dsa fixture block $i " 
	i=$((i + 1))
done | head -c 4096 >msg-4k.bin

for m in empty 4k; do
	$O pkeyutl -sign -rawin -inkey "$tmp/k.pem" -in "msg-$m.bin" \
		-out "sig-$m.bin" -pkeyopt deterministic:1
	$O pkeyutl -verify -rawin -inkey "$tmp/k.pem" -in "msg-$m.bin" -sigfile "sig-$m.bin"
done
