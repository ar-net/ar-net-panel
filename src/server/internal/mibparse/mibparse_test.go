package mibparse

import (
	"encoding/json"
	"strings"
	"testing"
)

const sampleMIB = `
TEST-MIB DEFINITIONS ::= BEGIN

IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE
        FROM SNMPv2-SMI;

testMIB MODULE-IDENTITY
    LAST-UPDATED "202001010000Z"
    ORGANIZATION "Test Org"
    CONTACT-INFO "test@example.com"
    DESCRIPTION
        "Sample MIB for unit tests"
    ::= { enterprises 99999 }

testObject OBJECT-TYPE
    SYNTAX     Integer32
    MAX-ACCESS read-only
    STATUS     current
    DESCRIPTION "Top-level test object"
    ::= { testMIB 1 }

testChild OBJECT-TYPE
    SYNTAX     Integer32
    MAX-ACCESS read-only
    STATUS     current
    DESCRIPTION "Child scalar"
    ::= { testObject 2 }

-- ignored comment with brace { not a def }

END
`

func TestParseSampleMIB(t *testing.T) {
	res, err := Parse(sampleMIB)
	if err != nil {
		t.Fatal(err)
	}
	if res.ModuleName != "TEST-MIB" {
		t.Fatalf("module=%q want TEST-MIB", res.ModuleName)
	}
	flat := flatten(res.Tree)
	want := map[string]string{
		"testMIB":    "1.3.6.1.4.1.99999",
		"testObject": "1.3.6.1.4.1.99999.1",
		"testChild":  "1.3.6.1.4.1.99999.1.2",
	}
	for name, oid := range want {
		if flat[name] != oid {
			t.Fatalf("%s=%q want %q; tree=%s", name, flat[name], oid, debugJSON(res.Tree))
		}
	}
	if flat["testChild"] == "" || !strings.HasPrefix(flat["testChild"], flat["testObject"]+".") {
		t.Fatalf("expected testChild nested under testObject in tree")
	}
}

func TestParseNumericOID(t *testing.T) {
	mib := `
FOO-MIB DEFINITIONS ::= BEGIN
    directNode OBJECT-TYPE
        SYNTAX INTEGER
        MAX-ACCESS read-only
        STATUS current
        DESCRIPTION "x"
        ::= { 1 3 6 1 99 }
END
`
	res, err := Parse(mib)
	if err != nil {
		t.Fatal(err)
	}
	flat := flatten(res.Tree)
	if flat["directNode"] != "1.3.6.1.99" {
		t.Fatalf("got %q", flat["directNode"])
	}
}

func flatten(nodes []Node) map[string]string {
	out := make(map[string]string)
	var walk func([]Node)
	walk = func(ns []Node) {
		for _, n := range ns {
			if n.Name != "" {
				out[n.Name] = n.OID
			}
			if len(n.Children) > 0 {
				walk(n.Children)
			}
		}
	}
	walk(nodes)
	return out
}

func debugJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}