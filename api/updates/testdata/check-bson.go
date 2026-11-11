// Run in a scratch backend archive using its existing Mongo BSON dependency:
// go run -mod=vendor check-bson.go /path/to/core/api/updates/testdata [-update]
// Core deliberately gains no Mongo module dependency.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"github.com/qdynamicsco/admrl-core/api/updates"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool, why string) {
	if !ok {
		panic(why)
	}
}
func main() {
	dir := os.Args[1]
	raw, err := os.ReadFile(filepath.Join(dir, "board-artifact-v2.json"))
	check(err)
	var vector struct {
		PublicKey string                `json:"public_key"`
		Artifact  updates.BoardArtifact `json:"artifact"`
	}
	check(json.Unmarshal(raw, &vector))
	a := vector.Artifact
	encoded, err := bson.Marshal(a)
	check(err)
	golden := []byte(hex.EncodeToString(encoded) + "\n")
	path := filepath.Join(dir, "board-artifact-v2.bson.hex")
	if len(os.Args) > 2 && os.Args[2] == "-update" {
		check(os.WriteFile(path, golden, 0644))
	}
	saved, err := os.ReadFile(path)
	check(err)
	require(bytes.Equal(saved, golden), "BSON golden drift")
	var got updates.BoardArtifact
	check(bson.Unmarshal(encoded, &got))
	require(reflect.DeepEqual(a, got), "BSON round trip drift")
	var doc bson.M
	check(bson.Unmarshal(encoded, &doc))
	boot, ok := doc["boot_signature"].(bson.D)
	require(ok, "missing nested persisted descriptor")
	require(len(boot) == 3, "unexpected descriptor fields")
	require(boot[0].Key == "url" && boot[0].Value == a.BootSignature.URL, "persisted URL")
	require(boot[1].Key == "sha256" && boot[1].Value == a.BootSignature.SHA256, "persisted hash")
	require(boot[2].Key == "size" && boot[2].Value == a.BootSignature.Size, "persisted int64 size")
	// Build the exact old ten-field type (same tags and order, no key 11).
	typ := reflect.TypeOf(a)
	require(typ.NumField() == 11, "artifact field inventory drift")
	fields := make([]reflect.StructField, 10)
	for i := range fields {
		fields[i] = typ.Field(i)
	}
	old := reflect.New(reflect.StructOf(fields))
	check(bson.Unmarshal(encoded, old.Interface()))
	s := old.Elem()
	statement := updates.BoardStatement(s.Field(0).String(), uint32(s.Field(1).Uint()), s.Field(2).String(), s.Field(3).String(), s.Field(4).String(), s.Field(6).String(), s.Field(7).Int())
	pub, err := base64.StdEncoding.DecodeString(vector.PublicKey)
	check(err)
	require(!ed25519.Verify(pub, statement, s.Field(9).Bytes()), "old BSON decoder accepted v2 crypto")
	// Nil is absent and byte-identical to the pre-v2 type.
	a.BootSignature = nil
	legacy, err := bson.Marshal(a)
	check(err)
	oldRaw, err := bson.Marshal(old.Interface())
	check(err)
	require(bytes.Equal(legacy, oldRaw), "nil BSON encoding changed")
	check(bson.Unmarshal(legacy, &doc))
	// Decode into a fresh map: BSON unmarshal may retain existing map keys.
	var clean bson.M
	check(bson.Unmarshal(legacy, &clean))
	_, present := clean["boot_signature"]
	require(!present, "nil persisted as null")
	clean["boot_signature"] = nil
	null, err := bson.Marshal(clean)
	check(err)
	check(bson.Unmarshal(null, &got))
	require(got.BootSignature == nil, "BSON null must mean legacy")
	require(bytes.Equal(a.Statement(), got.Statement()), "BSON null statement changed")
	fmt.Println("PASS: real BSON golden/round trip, persisted URL/hash/int64 size, nil bytes, null legacy, old decoder rejects v2 crypto")
}
