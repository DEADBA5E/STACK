package main

import (
	"bytes"
	"cmp"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
)

var packages = []string{"vm"}

func main() {
	if err := write(os.Stdout, packages); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func write(w io.Writer, dirs []string) error {
	for _, dir := range dirs {
		api, err := describe(dir)
		if err != nil {
			return errors.Wrapf(err, "describe %s", dir)
		}
		if _, err := fmt.Fprintf(w, "-- %s.txt --\n%s", strings.ReplaceAll(dir, "/", "-"), api); err != nil {
			return err
		}
	}
	return nil
}

type decl struct {
	comments []*ast.CommentGroup
	kind     int
	name     string
	node     ast.Decl
}

func describe(dir string) ([]byte, error) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(info os.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	if len(pkgs) != 1 {
		return nil, errors.Newf("want one package, found %d", len(pkgs))
	}
	var name string
	var decls []decl
	for pkgName, pkg := range pkgs {
		name = pkgName
		for _, file := range pkg.Files {
			ast.FileExports(file)
			for _, node := range file.Decls {
				if d, ok := exported(node); ok {
					d.comments = file.Comments
					decls = append(decls, d)
				}
			}
		}
	}
	slices.SortFunc(decls, func(a, b decl) int {
		return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.name, b.name))
	})
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "package %s\n", name)
	for _, d := range decls {
		buf.WriteString("\n")
		if err := printer.Fprint(&buf, fset, &printer.CommentedNode{Comments: d.comments, Node: d.node}); err != nil {
			return nil, err
		}
		buf.WriteString("\n")
	}
	return format.Source(buf.Bytes())
}

func exported(node ast.Decl) (decl, bool) {
	switch n := node.(type) {
	case *ast.FuncDecl:
		n.Body = nil
		if n.Recv == nil {
			return decl{kind: 4, name: n.Name.Name, node: n}, true
		}
		return decl{kind: 5, name: receiver(n.Recv.List[0].Type) + "." + n.Name.Name, node: n}, true
	case *ast.GenDecl:
		if n.Tok == token.IMPORT || len(n.Specs) == 0 {
			return decl{}, false
		}
		kind := map[token.Token]int{token.CONST: 1, token.TYPE: 3, token.VAR: 2}[n.Tok]
		return decl{kind: kind, name: first(n.Specs[0]), node: n}, true
	}
	return decl{}, false
}

func receiver(expr ast.Expr) string {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return ""
}

func first(spec ast.Spec) string {
	switch s := spec.(type) {
	case *ast.TypeSpec:
		return s.Name.Name
	case *ast.ValueSpec:
		return s.Names[0].Name
	}
	return ""
}
