package keyring

import (
	"reflect"
	"strings"
	"testing"

	"github.com/patrickdk77/kanebitsu/api"
)

const specExample = `1 of [2 of [1 of [tpm:m1, tpm:m2, tpm:m3], tang:https://unlock.example/?thp=AbC&attest=tpm], awskms:arn:aws:kms:us-east-1:111122223333:key/abcd, 2 of [age:age1pq1aaa, age:age1pq1bbb, age:age1pq1ccc]]`

func testNodes(names ...string) []api.NodeInfo {
	out := make([]api.NodeInfo, 0, len(names))
	for _, n := range names {
		out = append(out, api.NodeInfo{Name: n, TPMWrapPub: "pub-" + n, TPMAKPub: "ak-" + n})
	}
	return out
}

func TestParsePolicySpecExample(t *testing.T) {
	p, err := ParsePolicy(specExample)
	if err != nil {
		t.Fatal(err)
	}
	if p.Threshold != 1 || len(p.Children) != 3 {
		t.Fatalf("root %+v", p)
	}
	g := p.Children[0]
	if g.Threshold != 2 || len(g.Children) != 2 || g.Children[0].Threshold != 1 || len(g.Children[0].Children) != 3 {
		t.Fatalf("r.0 %+v", g)
	}
	if s := g.Children[0].Children[1].Slot; s.Type != "tpm" || s.Name != "m2" || s.Params["node"] != "m2" {
		t.Fatalf("tpm slot %+v", s)
	}
	tang := g.Children[1].Slot
	want := map[string]string{"url": "https://unlock.example/", "thp": "AbC", "attest": "tpm"}
	if tang.Type != "tang" || !reflect.DeepEqual(tang.Params, want) {
		t.Fatalf("tang slot %+v", tang)
	}
	if s := p.Children[1].Slot; s.Params["keyArn"] != "arn:aws:kms:us-east-1:111122223333:key/abcd" {
		t.Fatalf("awskms slot %+v", s)
	}
	if s := p.Children[2].Children[2].Slot; s.Params["recipient"] != "age1pq1ccc" {
		t.Fatalf("age slot %+v", s)
	}

	tree, err := buildTree(p, rootNodeID, testNodes("m1", "m2", "m3"), newSlotIDs(nil))
	if err != nil {
		t.Fatal(err)
	}
	if tree.Children[0].Children[0].Children[2].ID != "r.0.0.2" {
		t.Fatalf("node id %s", tree.Children[0].Children[0].Children[2].ID)
	}
	var ids []string
	walkLeaves(&tree, func(n *api.PolicyNode) { ids = append(ids, n.Slot.ID) })
	wantIDs := []string{"tpm-m1", "tpm-m2", "tpm-m3", "tang-0", "awskms-0", "age-0", "age-1", "age-2"}
	if !reflect.DeepEqual(ids, wantIDs) {
		t.Fatalf("slot ids %v", ids)
	}
	if pub := tree.Children[0].Children[0].Children[0].Slot.Params["pub"]; pub != "pub-m1" {
		t.Fatalf("tpm pub %q", pub)
	}
	formatted := FormatPolicy(&tree)
	wantFmt := `1 of [2 of [1 of [tpm:m1, tpm:m2, tpm:m3], tang:https://unlock.example/?attest=tpm&thp=AbC], awskms:arn:aws:kms:us-east-1:111122223333:key/abcd, 2 of [age:age1pq1aaa, age:age1pq1bbb, age:age1pq1ccc]]`
	if formatted != wantFmt {
		t.Fatalf("format\n got %s\nwant %s", formatted, wantFmt)
	}
	again, err := ParsePolicy(formatted)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again, p) {
		t.Fatalf("round trip changed the policy")
	}
}

func TestParsePolicyRoundTrips(t *testing.T) {
	cases := []string{
		"tpm:m1",
		"password:admin",
		"1 of [awskms:arn:aws:kms:eu-west-1:1:key/x]",
		"2 of [tpm:m1, tpm:m2, password:break-glass]",
		"1 of [tang:https://[2001:db8::1]:8080/adv?x=1&thp=T1, tpm:m1]",
		"1 of [tang:http://tang.example/?attest=none&thp=Q]",
		"1 of [tang:https://unlock.example/?thp=T&kem=K-_1&attest=tpm&x=2, tpm:m1]",
		"1 of [gcpkms:projects/p1/locations/global/keyRings/r1/cryptoKeys/k1, azurekv:https://v1.vault.example/keys/k1/0123abcd]",
		"3 of [1 of [1 of [1 of [tpm:m1]]], age:age1yubikey1qxyz, password:p, tpm:m2]",
	}
	nodes := testNodes("m1", "m2")
	for _, expr := range cases {
		p, err := ParsePolicy(expr)
		if err != nil {
			t.Errorf("%s: %v", expr, err)
			continue
		}
		tree, err := buildTree(p, rootNodeID, nodes, newSlotIDs(nil))
		if err != nil {
			t.Errorf("%s: build: %v", expr, err)
			continue
		}
		f := FormatPolicy(&tree)
		p2, err := ParsePolicy(f)
		if err != nil {
			t.Errorf("%s: reparse %q: %v", expr, f, err)
			continue
		}
		if !reflect.DeepEqual(p, p2) {
			t.Errorf("%s: round trip via %q changed the policy", expr, f)
		}
		tree2, _ := buildTree(p2, rootNodeID, nodes, newSlotIDs(nil))
		if f2 := FormatPolicy(&tree2); f2 != f {
			t.Errorf("format is not stable: %q then %q", f, f2)
		}
	}
}

func TestParsePolicyWhitespace(t *testing.T) {
	a, err := ParsePolicy("2of[tpm:m1,tpm:m2,awskms:arn:x]")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParsePolicy(" \n 2  of \t [ tpm : m1 ,\n tpm:m2 , awskms:  arn:x  ] ")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("whitespace changed the policy")
	}
}

func TestParsePolicyTangParams(t *testing.T) {
	s, err := ParseSlot("tang:https://t.example:8443/base?k=v&thp=abc")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"url": "https://t.example:8443/base?k=v", "thp": "abc", "attest": "tpm"}
	if !reflect.DeepEqual(s.Params, want) {
		t.Fatalf("params %v", s.Params)
	}
	s, err = ParseSlot("tang:https://t.example/?attest=none")
	if err != nil {
		t.Fatal(err)
	}
	if s.Params["attest"] != "none" || s.Params["url"] != "https://t.example/" {
		t.Fatalf("params %v", s.Params)
	}
	if _, ok := s.Params["thp"]; ok {
		t.Fatal("empty thp stored")
	}
}

func TestParsePolicyTangKEM(t *testing.T) {
	s, err := ParseSlot("tang:https://t.example:8443/base?k=v&thp=abc&kem=S-HA_256")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"url": "https://t.example:8443/base?k=v", "thp": "abc", "kem": "S-HA_256", "attest": "tpm"}
	if !reflect.DeepEqual(s.Params, want) {
		t.Fatalf("params %v", s.Params)
	}
	s, err = ParseSlot("tang:https://t.example/?thp=abc")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Params["kem"]; ok {
		t.Fatal("kem stored for a classical tang slot")
	}
	p, err := ParsePolicy("1 of [tang:https://t.example/x?kem=K1&attest=none&thp=T1]")
	if err != nil {
		t.Fatal(err)
	}
	tree, err := buildTree(p, rootNodeID, nil, newSlotIDs(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := tree.Children[0].Slot.Params; got["kem"] != "K1" || got["url"] != "https://t.example/x" {
		t.Fatalf("stored params %v", got)
	}
	if got, want := FormatPolicy(&tree), "1 of [tang:https://t.example/x?attest=none&kem=K1&thp=T1]"; got != want {
		t.Fatalf("format %q, want %q", got, want)
	}
}

func TestParsePolicyErrors(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"0 of [tpm:m1]",
		"3 of [tpm:m1, tpm:m2]",
		"1 of []",
		"1 of [tpm:m1",
		"1 of [tpm:m1,]",
		"1 of tpm:m1",
		"1 [tpm:m1]",
		"of [tpm:m1]",
		"99999999999999999999 of [tpm:m1]",
		"tpm:m1]",
		"tpm:m1, tpm:m2",
		"tpm:",
		"tpm",
		":m1",
		"TPM:m1",
		"foo:bar",
		"tpm:m 1",
		"tpm:m1/x",
		"password:a b",
		"password:",
		"age:x25519",
		"tang:ftp://t.example/",
		"tang:https:///nohost",
		"tang:https://t.example/?attest=maybe",
		"tang:https://t.example/?thp=a&thp=b",
		"tang:https://t.example/?thp=",
		"tang:https://t.example/?kem=a&kem=b",
		"tang:https://t.example/?kem=",
		"tang:https://t.example/?thp=a&kem",
		"gcpkms:projects/p/locations/l/keyRings/r",
		"gcpkms:projects/p/locations/l/keyRings/r/cryptoKeys/",
		"gcpkms:projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
		"azurekv:http://v.vault.example/keys/k/1",
		"azurekv:https://v.vault.example/keys/k",
		"azurekv:https://v.vault.example/secrets/k/1",
		"1 of [tpm:m1] trailing",
		"awskms:arn\x00x",
		"awskms:arn:\u00e9",
		strings.Repeat("1 of [", 40) + "tpm:m1" + strings.Repeat("]", 40),
	}
	for _, expr := range bad {
		if p, err := ParsePolicy(expr); err == nil {
			t.Errorf("%q parsed to %+v", expr, p)
		}
	}
}

func TestParseSlot(t *testing.T) {
	s, err := ParseSlot(" tpm:m4 ")
	if err != nil || s.Type != "tpm" || s.Name != "m4" || s.Params["node"] != "m4" {
		t.Fatalf("%+v %v", s, err)
	}
	s, err = ParseSlot("password:ops")
	if err != nil || s.Name != "ops" || s.Params["name"] != "ops" {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []string{"1 of [tpm:m1]", "tpm:m1, tpm:m2", "tpm:m1]", ""} {
		if _, err := ParseSlot(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPolicyRefusesX25519Age(t *testing.T) {
	const x25519 = "age:age152mrkrlg83nvnt2yjwmnae777u9pcxerk4s9hsadlwh8axt7muks3fu3v9"
	const want = "X25519 age recipients (age1...) are not post-quantum: use an age1pq1 recipient"
	for _, expr := range []string{x25519, "1 of [tpm:m1, " + x25519 + "]"} {
		if p, err := ParsePolicy(expr); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParsePolicy(%q): %+v, %v", expr, p, err)
		}
	}
	if s, err := ParseSlot(x25519); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("ParseSlot(%q): %+v, %v", x25519, s, err)
	}
	for _, ok := range []string{"age:age1pq1aaa", "age:age1yubikey1qxyz"} {
		if _, err := ParseSlot(ok); err != nil {
			t.Errorf("ParseSlot(%q): %v", ok, err)
		}
	}
}

func TestBuildTreeErrors(t *testing.T) {
	cases := map[string]string{
		"duplicate tpm":      "2 of [tpm:m1, tpm:m1]",
		"duplicate password": "1 of [password:a, password:a]",
		"unknown node":       "1 of [tpm:m9]",
	}
	for name, expr := range cases {
		p, err := ParsePolicy(expr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := buildTree(p, rootNodeID, testNodes("m1"), newSlotIDs(nil)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := buildTree(p0(), rootNodeID, []api.NodeInfo{{Name: "m1"}}, newSlotIDs(nil)); err == nil {
		t.Error("tpm node without a wrap key accepted")
	}
}

func p0() *PolicySpec {
	return &PolicySpec{Slot: &SlotSpec{Type: "tpm", Name: "m1"}}
}
