// Package mibparse converts SMIv2 MIB module text into a nested OID tree (name, oid, children).
package mibparse

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Node is one vertex in the OID tree exposed to the MIB Browser UI.
type Node struct {
	Name     string `json:"name"`
	OID      string `json:"oid"`
	Children []Node `json:"children,omitempty"`
}

// Result holds the parsed tree and an optional MODULE-IDENTITY symbol name.
type Result struct {
	ModuleName string
	Tree       []Node
}

// wellKnown maps common SNMPv2-SMI roots to dotted OID prefixes.
var wellKnown = map[string]string{
	"ccitt":        "0",
	"iso":          "1",
	"org":          "1.3",
	"dod":          "1.3.6",
	"internet":     "1.3.6.1",
	"directory":    "1.3.6.1.1",
	"mgmt":         "1.3.6.1.2",
	"mib-2":        "1.3.6.1.2.1",
	"experimental": "1.3.6.1.3",
	"private":      "1.3.6.1.4",
	"enterprises":  "1.3.6.1.4.1",
	"snmpModules":  "1.3.6.1.6.3",
	"snmpV2":       "1.3.6.1.6.3.1",
}

var (
	reModuleLine = regexp.MustCompile(`(?m)^\s*(\w[\w-]*)\s+DEFINITIONS\s+::=\s+BEGIN`)
	// Line-anchored so IMPORTS / EXPORTS blocks cannot bind to a distant MODULE-IDENTITY line.
	reSMIDef = regexp.MustCompile(`(?ims)^\s*(\w[\w-]*)\s+(?:OBJECT-TYPE|MODULE-IDENTITY|OBJECT\s+IDENTIFIER|OBJECT-IDENTITY)\b.*?\::=\s*\{\s*([^}]+?)\s*\}`)
	rePlainOID   = regexp.MustCompile(`(?m)^\s*(\w[\w-]*)\s+::=\s*\{\s*([^}]+?)\s*\}\s*$`)
)

var reImportsBlock = regexp.MustCompile(`(?is)\bIMPORTS\b.*?;`)

// Parse parses MIB module text and builds a nested OID tree for OBJECT-TYPE and MODULE-IDENTITY nodes.
func Parse(text string) (Result, error) {
	text = stripComments(text)
	text = reImportsBlock.ReplaceAllString(text, "\n")
	var moduleName string
	if m := reModuleLine.FindStringSubmatch(text); len(m) == 2 {
		moduleName = m[1]
	}

	paths := map[string][]string{}
	addPath := func(name, body string) {
		name = strings.TrimSpace(name)
		if name == "" || reservedSymbol(name) {
			return
		}
		paths[name] = tokenizeOIDBody(body)
	}

	for _, m := range reSMIDef.FindAllStringSubmatch(text, -1) {
		addPath(m[1], m[2])
	}
	for _, m := range rePlainOID.FindAllStringSubmatch(text, -1) {
		if _, seen := paths[m[1]]; !seen {
			addPath(m[1], m[2])
		}
	}

	resolved, err := resolveAll(paths)
	if err != nil {
		return Result{}, err
	}

	type namedOID struct {
		name string
		oid  string
	}
	var entries []namedOID
	for name := range paths {
		entries = append(entries, namedOID{name: name, oid: resolved[name]})
	}
	sort.Slice(entries, func(i, j int) bool {
		return oidLess(entries[i].oid, entries[j].oid)
	})

	treeEntries := make([]struct{ name, oid string }, len(entries))
	for i, e := range entries {
		treeEntries[i].name = e.name
		treeEntries[i].oid = e.oid
	}
	tree := assembleTree(treeEntries)
	if len(tree) == 0 {
		return Result{}, fmt.Errorf("nie znaleziono definicji OBJECT-TYPE ani MODULE-IDENTITY w pliku MIB")
	}
	return Result{ModuleName: moduleName, Tree: tree}, nil
}

func reservedSymbol(name string) bool {
	switch strings.ToUpper(name) {
	case "IMPORTS", "EXPORTS", "BEGIN", "END", "MACRO":
		return true
	default:
		return false
	}
}

func stripComments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lines := strings.Split(s, "\n")
	for _, line := range lines {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func tokenizeOIDBody(body string) []string {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}
	fields := strings.Fields(body)
	var out []string
	for _, f := range fields {
		f = strings.Trim(f, ",;")
		if f == "" {
			continue
		}
		if strings.HasPrefix(f, "(") && strings.HasSuffix(f, ")") {
			f = strings.Trim(f, "()")
		}
		out = append(out, f)
	}
	return out
}

func resolveAll(paths map[string][]string) (map[string]string, error) {
	full := make(map[string]string, len(wellKnown)+len(paths))
	for k, v := range wellKnown {
		full[k] = v
	}

	progress := true
	for progress {
		progress = false
		for name, path := range paths {
			if _, ok := full[name]; ok {
				continue
			}
			oid, ok := resolvePath(path, full)
			if ok {
				full[name] = oid
				progress = true
			}
		}
	}

	for name := range paths {
		if _, ok := full[name]; !ok {
			return nil, fmt.Errorf("nie można rozwiązać OID dla symbolu %q", name)
		}
	}
	return full, nil
}

func resolvePath(path []string, full map[string]string) (string, bool) {
	if len(path) == 0 {
		return "", false
	}
	if numericOID(path) {
		return strings.Join(path, "."), true
	}
	base, ok := full[path[0]]
	if !ok {
		return "", false
	}
	parts := strings.Split(base, ".")
	for i := 1; i < len(path); i++ {
		parts = append(parts, path[i])
	}
	return strings.Join(parts, "."), true
}

func numericOID(path []string) bool {
	if len(path) == 0 {
		return false
	}
	for _, p := range path {
		if !isOIDNumber(p) {
			return false
		}
	}
	return true
}

func isOIDNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func oidLess(a, b string) bool {
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if ap[i] == bp[i] {
			continue
		}
		an, aok := atoi(ap[i])
		bn, bok := atoi(bp[i])
		if aok && bok {
			return an < bn
		}
		return ap[i] < bp[i]
	}
	return len(ap) < len(bp)
}

func atoi(s string) (int, bool) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// assembleTree builds a nested tree by OID prefix; returns flat roots when nesting is ambiguous.
func assembleTree(entries []struct {
	name, oid string
}) []Node {
	if len(entries) == 0 {
		return nil
	}
	type item struct {
		name, oid string
	}
	items := make([]item, 0, len(entries))
	for _, e := range entries {
		if e.oid == "" {
			continue
		}
		items = append(items, item{name: e.name, oid: e.oid})
	}
	sort.Slice(items, func(i, j int) bool { return oidLess(items[i].oid, items[j].oid) })

	var roots []Node
	var stack []Node
	flush := func() {
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				roots = append(roots, n)
			} else {
				parent := &stack[len(stack)-1]
				parent.Children = append(parent.Children, n)
			}
		}
	}
	for _, it := range items {
		node := Node{Name: it.name, OID: it.oid}
		for len(stack) > 0 && !strings.HasPrefix(it.oid+".", stack[len(stack)-1].OID+".") {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				roots = append(roots, n)
			} else {
				parent := &stack[len(stack)-1]
				parent.Children = append(parent.Children, n)
			}
		}
		stack = append(stack, node)
	}
	flush()
	if len(roots) == 0 {
		for _, it := range items {
			roots = append(roots, Node{Name: it.name, OID: it.oid})
		}
	}
	return roots
}