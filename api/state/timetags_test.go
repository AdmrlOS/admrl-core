package state

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestNoTimeFieldOmitemptyJSON: encoding/json never omits a time.Time with
// omitempty (a struct is never "empty"), so an unset time renders as
// 0001-01-01T00:00:00Z. Every time.Time field in api/ uses omitzero for
// JSON instead (CBOR tags are separate and unchanged).
func TestNoTimeFieldOmitemptyJSON(t *testing.T) {
	root := ".."
	fs := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fs, p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			field, ok := n.(*ast.Field)
			if !ok || field.Tag == nil {
				return true
			}
			sel, ok := field.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Time" {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "time" {
				return true
			}
			tag := reflect.StructTag(strings.Trim(field.Tag.Value, "`"))
			if opts := strings.Split(tag.Get("json"), ","); len(opts) > 1 {
				for _, o := range opts[1:] {
					if o == "omitempty" {
						t.Errorf("%s: time.Time with json omitempty renders year 1 when unset; use omitzero", fs.Position(field.Pos()))
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
