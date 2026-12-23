package driver

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/patrickdk77/kanebitsu/api"
)

const gcpAudience = "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/pool/providers/prov"

func podAttrs() map[string]string {
	return map[string]string{ //nolint:gosec // test pod attributes, not a credential
		AttrPodNamespace:               "shop",
		AttrPodName:                    "web-7d9f",
		AttrPodUID:                     "0b6c1f2e-uid",
		AttrServiceAccount:             "web",
		"csi.storage.k8s.io/ephemeral": "true",
		AttrSecrets:                    `[{"id":"prod/db","file":"db.json"},{"id":"prod/api","region":"eu-west-1","file":"api"}]`,
		AttrTokens: `{"sts.amazonaws.com":{"token":"aws-tok","expirationTimestamp":"2026-12-21T13:00:00Z"},` +
			`"api://AzureADTokenExchange":{"token":"az-tok","expirationTimestamp":"2026-12-21T13:00:00Z"},` +
			`"` + gcpAudience + `":{"token":"gcp-tok","expirationTimestamp":"2026-12-21T13:00:00Z"}}`,
	}
}

func TestParseAttributes(t *testing.T) {
	a := podAttrs()
	a[AttrRegion] = "us-east-2"
	va, err := ParseAttributes(a)
	if err != nil {
		t.Fatal(err)
	}
	want := api.PodIdentity{
		Namespace:      "shop",
		Name:           "web-7d9f",
		UID:            "0b6c1f2e-uid",
		ServiceAccount: "web",
		Token:          "aws-tok",
		TokenExpiry:    time.Date(2026, 12, 21, 13, 0, 0, 0, time.UTC),
		Tokens: map[string]string{
			"sts.amazonaws.com":          "aws-tok",
			"api://AzureADTokenExchange": "az-tok",
			gcpAudience:                  "gcp-tok",
		},
	}
	if !reflect.DeepEqual(va.Pod, want) {
		t.Errorf("pod = %+v\nwant  %+v", va.Pod, want)
	}
	wantRefs := []api.SecretRef{
		{Provider: "aws", ID: "prod/db", Region: "us-east-2", File: "db.json"},
		{Provider: "aws", ID: "prod/api", Region: "eu-west-1", File: "api"},
	}
	if !reflect.DeepEqual(va.Refs, wantRefs) {
		t.Errorf("refs = %+v, want %+v", va.Refs, wantRefs)
	}
	if va.FileMode != 0o440 {
		t.Errorf("default file mode = %o, want 440", va.FileMode)
	}
}

func TestParseAttributesNoRegion(t *testing.T) {
	va, err := ParseAttributes(podAttrs())
	if err != nil {
		t.Fatal(err)
	}
	if va.Refs[0].Region != "" || va.Refs[1].Region != "eu-west-1" {
		t.Errorf("regions = %q %q", va.Refs[0].Region, va.Refs[1].Region)
	}
}

func TestParseProviders(t *testing.T) {
	a := podAttrs()
	a[AttrRegion] = "us-east-2"
	a[AttrSecrets] = `[
		{"id":"prod/db","file":"aws-default"},
		{"provider":"aws","id":"prod/x","file":"aws"},
		{"provider":"GCP","id":"projects/p/secrets/s","file":"gcp"},
		{"provider":"azure","id":"https://v.vault.example/secrets/n","file":"az"}]`
	va, err := ParseAttributes(a)
	if err != nil {
		t.Fatal(err)
	}
	want := []api.SecretRef{
		{Provider: api.ProviderAWS, ID: "prod/db", Region: "us-east-2", File: "aws-default"},
		{Provider: api.ProviderAWS, ID: "prod/x", Region: "us-east-2", File: "aws"},
		{Provider: api.ProviderGCP, ID: "projects/p/secrets/s", File: "gcp"},
		{Provider: api.ProviderAzure, ID: "https://v.vault.example/secrets/n", File: "az"},
	}
	if !reflect.DeepEqual(va.Refs, want) {
		t.Errorf("refs = %+v\nwant   %+v", va.Refs, want)
	}
	if !needsRole(va.Refs) || needsRole(va.Refs[2:]) {
		t.Errorf("needsRole wrong")
	}

	a[AttrSecrets] = `[{"provider":"ibm","id":"x","file":"f"}]`
	if _, err := ParseAttributes(a); err == nil || !strings.Contains(err.Error(), "unknown provider") {
		t.Errorf("unknown provider: err = %v", err)
	}
}

func TestParseFileMode(t *testing.T) {
	for _, c := range []struct {
		in   string
		want os.FileMode
	}{{"", 0o440}, {"0400", 0o400}, {"640", 0o640}, {" 0444 ", 0o444}, {"0", 0}} {
		in, want := c.in, c.want
		a := podAttrs()
		a[AttrFileMode] = in
		va, err := ParseAttributes(a)
		if err != nil {
			t.Errorf("fileMode %q: %v", in, err)
			continue
		}
		if va.FileMode != want {
			t.Errorf("fileMode %q = %o, want %o", in, va.FileMode, want)
		}
	}
	for _, in := range []string{"0999", "1777", "4440", "rw-r-----", "-1", "0x1ff"} {
		a := podAttrs()
		a[AttrFileMode] = in
		if _, err := ParseAttributes(a); err == nil {
			t.Errorf("fileMode %q accepted", in)
		}
	}
}

func TestParseSecretsErrors(t *testing.T) {
	for name, raw := range map[string]string{
		"missing":       "",
		"empty array":   "[]",
		"not json":      "prod/db",
		"object":        `{"id":"a","file":"b"}`,
		"no id":         `[{"file":"b"}]`,
		"no file":       `[{"id":"a"}]`,
		"dot":           `[{"id":"a","file":"."}]`,
		"dotdot":        `[{"id":"a","file":".."}]`,
		"slash":         `[{"id":"a","file":"../etc/passwd"}]`,
		"subdir":        `[{"id":"a","file":"x/y"}]`,
		"nul":           `[{"id":"a","file":"x\u0000y"}]`,
		"duplicate":     `[{"id":"a","file":"f"},{"id":"b","file":"f"}]`,
		"unknown field": `[{"id":"a","file":"f","version":"1"}]`,
	} {
		a := podAttrs()
		a[AttrSecrets] = raw
		if _, err := ParseAttributes(a); err == nil {
			t.Errorf("%s: secrets %q accepted", name, raw)
		}
	}
}

func TestParsePodAttributesRequired(t *testing.T) {
	for _, k := range []string{AttrPodNamespace, AttrPodName, AttrPodUID, AttrServiceAccount} {
		a := podAttrs()
		delete(a, k)
		if _, err := ParseAttributes(a); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("without %s: err = %v", k, err)
		}
	}
}

func TestParseRoleARNAttribute(t *testing.T) {
	a := podAttrs()
	a[AttrRoleARN] = " arn:aws:iam::111122223333:role/web "
	va, err := ParseAttributes(a)
	if err != nil {
		t.Fatal(err)
	}
	if va.Pod.RoleARN != "arn:aws:iam::111122223333:role/web" {
		t.Errorf("RoleARN = %q", va.Pod.RoleARN)
	}
}

func TestParseTokens(t *testing.T) {
	tok, ok, err := ParseTokens(podAttrs())
	if err != nil || !ok {
		t.Fatalf("ok %v err %v", ok, err)
	}
	if tok.AWS != "aws-tok" || !tok.AWSExpiry.Equal(time.Date(2026, 12, 21, 13, 0, 0, 0, time.UTC)) || len(tok.All) != 3 {
		t.Errorf("tokens = %+v", tok)
	}

	tok, ok, err = ParseTokens(map[string]string{AttrTokens: `{"api://AzureADTokenExchange":{"token":"az","expirationTimestamp":"2026-12-21T13:00:00Z"}}`}) //nolint:gosec // test token attribute JSON, not a credential
	if err != nil || !ok || tok.AWS != "" || !tok.AWSExpiry.IsZero() || tok.All["api://AzureADTokenExchange"] != "az" {
		t.Errorf("azure only: %+v ok %v err %v", tok, ok, err)
	}

	if _, ok, err = ParseTokens(map[string]string{}); ok || err != nil {
		t.Errorf("no attribute: ok %v err %v", ok, err)
	}
	if _, ok, err = ParseTokens(map[string]string{AttrTokens: `{}`}); ok || err != nil {
		t.Errorf("empty map: ok %v err %v", ok, err)
	}
	if _, _, err = ParseTokens(map[string]string{AttrTokens: `not json`}); err == nil {
		t.Errorf("bad JSON accepted")
	}
	tok, ok, err = ParseTokens(map[string]string{AttrTokens: `{"":{"token":"kube","expirationTimestamp":"2026-12-21T13:00:00Z"},"api://AzureADTokenExchange":{"token":"az","expirationTimestamp":"2026-12-21T13:00:00Z"}}`}) //nolint:gosec // test token attribute JSON, not a credential
	if _, kept := tok.All[""]; err != nil || !ok || kept || len(tok.All) != 1 || !tok.EmptyAudience {
		t.Errorf("empty audience: %+v ok %v err %v", tok, ok, err)
	}
	tok, ok, err = ParseTokens(map[string]string{AttrTokens: `{"":{"token":"kube","expirationTimestamp":"2026-12-21T13:00:00Z"}}`}) //nolint:gosec // test token attribute JSON, not a credential
	if err != nil || ok || tok.All != nil || !tok.EmptyAudience {
		t.Errorf("only an empty audience: %+v ok %v err %v", tok, ok, err)
	}
	a := podAttrs()
	a[AttrTokens] = "not json"
	if _, err = ParseAttributes(a); err == nil {
		t.Errorf("ParseAttributes accepted a bad tokens attribute")
	}
	delete(a, AttrTokens)
	va, err := ParseAttributes(a)
	if err != nil || va.Pod.Token != "" || va.Pod.Tokens != nil {
		t.Errorf("no tokens attribute: pod %+v err %v", va.Pod, err)
	}
}

func TestParseMountGroup(t *testing.T) {
	for in, want := range map[string]int{"": 0, "0": 0, "2000": 2000} {
		if g, err := parseMountGroup(in); err != nil || g != want {
			t.Errorf("%q = %d, %v", in, g, err)
		}
	}
	for _, in := range []string{"-1", "staff", "4294967296"} {
		if _, err := parseMountGroup(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
