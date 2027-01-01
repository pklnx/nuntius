package store_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Every audit row takes its actor from the store (WithActor). A fixed one, for
// example in a new write, must stand here with its reason.
func TestNoFixedAuditActor(t *testing.T) {
	want := []string{
		// Only the command tls renew calls it.
		`RenewTLS: "cli"`,
		// The ACME worker of serve: no person.
		`Select: "acme-worker"`,
		// Its callers are in this list, if they do not give the actor of the store.
		`tlsAudit: actor`,
	}
	files, err := os.ReadDir(".")
	must(t, err)
	fixed := map[string]bool{}
	fset := token.NewFileSet()
	for _, e := range files {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(e.Name())
		must(t, err)
		file, err := parser.ParseFile(fset, e.Name(), src, 0)
		must(t, err)
		text := func(n ast.Node) string {
			return string(src[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
		}
		for _, decl := range file.Decls {
			f, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			actor := func(n ast.Node) {
				if s := text(n); s != "s.actor" && s != "ss.actor" {
					fixed[f.Name.Name+": "+s] = true
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					if text(n.Fun) == "tlsAudit" {
						actor(n.Args[2])
					}
				case *ast.CompositeLit:
					if n.Type == nil || text(n.Type) != "db.InsertAuditParams" {
						break
					}
					for _, field := range n.Elts {
						if kv, ok := field.(*ast.KeyValueExpr); ok && text(kv.Key) == "Actor" {
							actor(kv.Value)
						}
					}
				case *ast.BasicLit:
					if n.Kind == token.STRING && strings.Contains(strings.ToLower(n.Value), "into audit_log") {
						t.Errorf("%s writes audit_log with SQL of its own: use InsertAudit", f.Name.Name)
					}
				}
				return true
			})
		}
	}
	if got := slices.Sorted(maps.Keys(fixed)); !reflect.DeepEqual(got, want) {
		t.Errorf("actors that are not the one of the store:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
