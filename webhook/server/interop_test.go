package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anatol/clevis.go"

	"github.com/patrickdk77/kanebitsu/webhook/internal/tang"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

func TestClevisClientAgainstServer(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.RequireAttest = false })
	cfg := fmt.Sprintf(`{"url":%q,"thp":%q}`, e.ts.URL, e.thp)
	jwe, err := clevis.Encrypt(secret, "tang", cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := clevis.Decrypt(jwe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("clevis round trip mismatch")
	}

	wrapped := e.wrap(tangslot.AttestNone, secret)
	pt, err := clevis.Decrypt(wrapped[1:])
	if err != nil {
		t.Fatalf("clevis cannot decrypt a tangslot JWE: %v", err)
	}
	aad := e.req(tangslot.AttestNone).AAD()
	want := append(binary.BigEndian.AppendUint16(nil, uint16(len(aad))), aad...)
	want = append(want, secret...)
	if !bytes.Equal(pt, want) {
		t.Fatal("clevis plaintext is not the framed secret")
	}
}

func copyStockKeys(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, pat := range []string{"*.jwk", ".*.jwk"} {
		files, _ := filepath.Glob(filepath.Join("..", "testdata", "tangkeys", pat))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(f)), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

const (
	stockSign       = "D9PhbUsoRR8X7JplTtba1ZEhgg_NKf_5waxK9k_gjLg"
	stockExch       = "dFS8kG4bYnFTimBT8X6z-CuOpiKzrQeqeSdPV8GA_5M"
	stockHiddenSign = "Gf9gc2pdFn4J0I2Ix9zNvd_2nqIr6MD-UaaSmqxSzcI"
)

func TestStockTangKeyDirAndRotation(t *testing.T) {
	dir := copyStockKeys(t)
	keys, created, err := LoadKeyDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(created) != 1 || !strings.HasSuffix(created[0], kemSuffix) {
		t.Fatalf("created %v in a stock tang dir, want one ML-KEM key", created)
	}
	if thps := keys.SigningThumbprints(); len(thps) != 1 || thps[0] != stockSign {
		t.Fatalf("advertised signing keys %v", thps)
	}
	e := newEnv(t, func(o *Options) { o.Keys = keys; o.RequireAttest = false })
	e.thp = stockSign

	get := func(path string) (int, []byte) {
		resp, err := e.client.Get(e.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	code, b := get("/adv/" + stockHiddenSign)
	if code != http.StatusOK {
		t.Fatalf("adv for rotated key: %d", code)
	}
	if _, err := tang.ParseAdvertisement(b); err != nil {
		t.Fatal(err)
	}
	if code, _ := get("/adv/" + stockExch); code != http.StatusNotFound {
		t.Fatalf("adv for an exchange key: %d", code)
	}
	code, b = get("/adv")
	adv, err := tang.ParseAdvertisement(b)
	if code != http.StatusOK || err != nil || len(adv.Verify) != 1 || len(adv.Exchange) != 1 {
		t.Fatalf("default adv: %d %v", code, err)
	}

	wrapped := e.wrap(tangslot.AttestNone, secret)

	if err := os.Rename(filepath.Join(dir, stockExch+".jwk"), filepath.Join(dir, "."+stockExch+".jwk")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadKeyDir(dir); err == nil {
		t.Fatal("loaded a dir without an advertised exchange key")
	}
	if _, err := writeNewKey(dir, tang.AlgExchange); err != nil {
		t.Fatal(err)
	}
	rotated, _, err := LoadKeyDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	e2 := newEnv(t, func(o *Options) { o.Keys = rotated; o.RequireAttest = false })
	e2.thp = stockSign
	got, err := e2.slot(nil, nil).Unwrap(context.Background(), e2.req(tangslot.AttestNone), wrapped, nil)
	if err != nil {
		t.Fatalf("unwrap through a rotated exchange key: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("secret mismatch")
	}
}
