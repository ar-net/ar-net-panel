package mibparse

import "testing"

func TestParseObjectType(t *testing.T) {
	src := `
IF-MIB DEFINITIONS ::= BEGIN
interfaces OBJECT IDENTIFIER ::= { mib-2 2 }
ifNumber OBJECT-TYPE
    SYNTAX INTEGER
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "y"
    ::= { interfaces 1 }
END
`
	res, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tree) < 1 {
		t.Fatalf("expected tree nodes, got %d", len(res.Tree))
	}
	found := false
	var walk func([]Node)
	walk = func(nodes []Node) {
		for _, n := range nodes {
			if n.Name == "ifNumber" && stringsHasPrefix(n.OID, "1.3.6.1.2.1.2") {
				found = true
			}
			walk(n.Children)
		}
	}
	walk(res.Tree)
	if !found {
		t.Fatalf("ifNumber oid missing: %+v", res.Tree)
	}
}

func stringsHasPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}
