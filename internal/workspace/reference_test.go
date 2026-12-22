// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/zentic-software/pshield/internal/policy"
)

// The reference configs are where people and agents look up the options, so
// they must list every key of the schema and no key that is not in it. These
// tests compare them with the structs the loaders decode into. They cannot
// check the comments: a change in what an option means is on the author.
const (
	profileReference   = "../../config/reference/profile.yaml"
	proxyToolReference = "../../config/reference/proxy-tool.yaml"
	siteReference      = "../../config/config.yaml"
	workspaceReference = "../../.pshield/config.yaml"
)

// schemaPaths collects the yaml key paths of typ into out, e.g.
// "network.allow" and "args.forced_append[].when". Map keys are data, so a
// map contributes only the structs in its values.
func schemaPaths(typ reflect.Type, prefix string, out map[string]bool) {
	switch typ.Kind() {
	case reflect.Pointer:
		schemaPaths(typ.Elem(), prefix, out)
	case reflect.Slice:
		schemaPaths(typ.Elem(), prefix+"[]", out)
	case reflect.Map:
		schemaPaths(typ.Elem(), prefix+".*", out)
	case reflect.Struct:
		if typ == reflect.TypeOf(policy.Mount{}) {
			// Mount has a custom unmarshaler. Only ro takes content mounts,
			// and only rw takes file and initial.
			if strings.HasSuffix(prefix, ".ro[]") {
				for _, k := range []string{"host", "sandbox", "mode", "content", "if_exists"} {
					out[prefix+"."+k] = true
				}
			}
			if strings.HasSuffix(prefix, ".rw[]") {
				out[prefix+".file"] = true
				out[prefix+".initial"] = true
			}
			return
		}
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if name == "" || name == "-" {
				continue
			}
			p := strings.TrimPrefix(prefix+"."+name, ".")
			out[p] = true
			schemaPaths(f.Type, p, out)
		}
	}
}

// documentedPaths collects the key paths present in a YAML node.
func documentedPaths(n *yaml.Node, prefix string, out map[string]bool) {
	switch n.Kind {
	case yaml.DocumentNode:
		documentedPaths(n.Content[0], prefix, out)
	case yaml.SequenceNode:
		for _, c := range n.Content {
			documentedPaths(c, prefix+"[]", out)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			p := strings.TrimPrefix(prefix+"."+n.Content[i].Value, ".")
			out[p] = true
			documentedPaths(n.Content[i+1], p, out)
		}
	}
}

// Keys that share a type need showing once: a section's fields are the same
// under append:, overwrite:, and a rule (and some are valid in only one of
// them), post hooks are like pre hooks, and the system bus like the session
// bus.
var equivalentPaths = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`^(commands\[\]\.)?(append|overwrite)\b`), "section"},
	{regexp.MustCompile(`\.hooks\.post\b`), ".hooks.pre"},
	{regexp.MustCompile(`\bdbus\.system\b`), "dbus.session"},
	{regexp.MustCompile(`^actions\.[^.]+`), "actions.*"},
}

func canonicalPath(p string) string {
	for _, e := range equivalentPaths {
		p = e.re.ReplaceAllString(p, e.with)
	}
	return p
}

// checkReference fails for each key of schema that data does not show, and
// for each key of data that schema does not know.
func checkReference(t *testing.T, data []byte, schema any) {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(schema); err != nil {
		t.Fatalf("not valid against the schema (a key removed or renamed?): %v", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{}
	documentedPaths(&doc, "", paths)
	documented := map[string]bool{}
	for p := range paths {
		documented[canonicalPath(p)] = true
	}
	want := map[string]bool{}
	schemaPaths(reflect.TypeOf(schema), "", want)
	missing := map[string]bool{}
	for p := range want {
		if p = canonicalPath(p); !documented[p] {
			missing[p] = true
		}
	}
	var sorted []string
	for p := range missing {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	for _, p := range sorted {
		t.Errorf("option %s is not documented", p)
	}
}

func readReference(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReference_Profile(t *testing.T) {
	checkReference(t, readReference(t, profileReference), &policy.Config{})
	// The real loader adds what a decode cannot see, such as templates,
	// regexes, ports, and install.method rules.
	if _, _, _, err := policy.LoadProfile("../../config", "../../config", profileReference); err != nil {
		t.Error(err)
	}
}

func TestReference_ProxyTool(t *testing.T) {
	data := readReference(t, proxyToolReference)
	checkReference(t, data, &policy.ProxyTool{})
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, policy.ProxyToolDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, policy.ProxyToolDir, "reference.yaml"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := policy.LoadProxyTool("", dir, "reference"); err != nil {
		t.Error(err)
	}
}

// config/config.yaml is the live default, so most options in it are commented
// out and it cannot be compared as YAML. Each key must appear as a key, live
// or commented, and the file must load.
func TestReference_Site(t *testing.T) {
	data := readReference(t, siteReference)
	want := map[string]bool{}
	schemaPaths(reflect.TypeOf(policy.DefaultsConfig{}), "", want)
	for p := range want {
		leaf := p[strings.LastIndexAny(p, ".]")+1:]
		if !regexp.MustCompile(`(?m)^[ \t#]*(- )?` + leaf + `:`).Match(data) {
			t.Errorf("option %s is not documented", p)
		}
	}
	if _, err := policy.LoadDefaults(filepath.Dir(siteReference)); err != nil {
		t.Error(err)
	}
}

// uncommentReference returns the commented-out reference of a workspace
// config: everything from its first "# ===" heading up to this repository's
// own settings, with one level of comment removed.
func uncommentReference(data []byte) []byte {
	var out []string
	started := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "# ===") {
			if strings.Contains(line, "this repository's settings") {
				break
			}
			started = true
			continue
		}
		if started {
			out = append(out, strings.TrimPrefix(strings.TrimPrefix(line, "#"), " "))
		}
	}
	return []byte(strings.Join(out, "\n"))
}

// The reference shows fields under both append: and overwrite:, which the
// loader refuses, so it is decoded strictly but not validated.
func TestReference_Workspace(t *testing.T) {
	data := uncommentReference(readReference(t, workspaceReference))
	if len(data) == 0 {
		t.Fatal("no reference found (\"# ===\" headings)")
	}
	checkReference(t, data, &Config{})
}
