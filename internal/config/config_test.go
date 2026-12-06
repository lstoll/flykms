package config

import (
	"os"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestExpand(t *testing.T) {
	lookup := env(map[string]string{"A": "aa", "B_2": "b"})
	for in, want := range map[string]string{
		"plain":        "plain",
		"${A}":         "aa",
		"x${A}y${B_2}": "xaayb",
		"$$":           "$",
		"$${A}":        "${A}",
		"a$b":          "a$b",
		"trailing$":    "trailing$",
	} {
		got, err := Expand(in, lookup)
		if err != nil {
			t.Errorf("Expand(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("Expand(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"${MISSING}", "${A", "${1A}", "${}"} {
		if _, err := Expand(in, lookup); err == nil {
			t.Errorf("Expand(%q): want error", in)
		}
	}
}

const testMK = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

const base = `
audience: https://kms.example.com
master_keys:
  active: k1
  keys:
    k1: ${MK}
issuers:
  - url: https://issuer.example.com
tokens:
  - name: node1
    token: ${NODE1}
policies:
  apiserver:
    members:
      - token: node1
      - issuer: https://issuer.example.com
        subject: system:serviceaccount:ns:*
    ops: [encrypt, decrypt]
`

func TestParse(t *testing.T) {
	// A secret containing YAML syntax must not alter structure, and one that
	// looks like a number must stay a string.
	tok := "abc: def\n- [x]  # not a comment ............"
	c, err := Parse([]byte(base), env(map[string]string{"MK": testMK, "NODE1": tok}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Tokens[0].Token != tok {
		t.Errorf("token = %q", c.Tokens[0].Token)
	}
	if c.Listen != ":8080" {
		t.Errorf("listen default = %q", c.Listen)
	}
	if len(c.Policies["apiserver"].Members) != 2 {
		t.Errorf("members = %v", c.Policies["apiserver"].Members)
	}
}

func TestParseErrors(t *testing.T) {
	good := map[string]string{"MK": testMK, "NODE1": strings.Repeat("x", 40)}
	for name, tc := range map[string]struct {
		yaml string
		env  map[string]string
	}{
		"missing env":    {base, map[string]string{"MK": testMK}},
		"short token":    {base, map[string]string{"MK": testMK, "NODE1": "short"}},
		"bad master key": {base, map[string]string{"MK": "AAAA", "NODE1": good["NODE1"]}},
		"unknown field":  {base + "bogus: 1\n", good},
		"unknown op":     {strings.Replace(base, "[encrypt, decrypt]", "[encrypt, launch]", 1), good},
		"unknown token":  {strings.Replace(base, "- token: node1", "- token: node2", 1), good},
		"unknown issuer": {strings.Replace(base, "- issuer: https://issuer.example.com", "- issuer: https://other.example.com", 1), good},
		"bad active":     {strings.Replace(base, "active: k1", "active: k2", 1), good},
		"bad revoked":    {base + "revoked_keys: [zz]\n", good},
		"bad issuer alg": {strings.Replace(base, "  - url: https://issuer.example.com\n", "  - url: https://issuer.example.com\n    algorithms: [HS256]\n", 1), good},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml), env(tc.env)); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestExampleConfig(t *testing.T) {
	b, err := os.ReadFile("../../flykms.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"FLYKMS_MASTER_KEY_K1": testMK, "KUBE1_NODE1_TOKEN": strings.Repeat("t", 40)}
	if _, err := Parse(b, env(vars)); err != nil {
		t.Fatal(err)
	}
}

func TestParseMasterKey(t *testing.T) {
	mk, err := ParseMasterKey(testMK)
	if err != nil || len(mk.Raw) != 32 || mk.FlySecretKey != "" {
		t.Fatalf("raw: %+v %v", mk, err)
	}
	mk, err = ParseMasterKey("fly:FLYKMS_MASTER:aGVsbG8=")
	if err != nil || mk.Raw != nil || mk.FlySecretKey != "FLYKMS_MASTER" || string(mk.FlyCiphertext) != "hello" {
		t.Fatalf("fly: %+v %v", mk, err)
	}
	for _, bad := range []string{"fly:", "fly:NAME", "fly::aGVsbG8=", "fly:NAME:!!!", "AAAA"} {
		if _, err := ParseMasterKey(bad); err == nil {
			t.Errorf("ParseMasterKey(%q): want error", bad)
		}
	}
}
