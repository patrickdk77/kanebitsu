package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/patrickdk77/kanebitsu/api"
	"github.com/patrickdk77/kanebitsu/slots/tpm"
	"github.com/patrickdk77/kanebitsu/webhook/tangslot"
)

func TestTPMQuoteWithExpectedPCRs(t *testing.T) {
	sim, err := simulator.Get()
	if err != nil {
		t.Skipf("TPM simulator unavailable: %v", err)
	}
	t.Cleanup(func() {
		if cerr := sim.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	tp, err := tpm.OpenTransport(tpm.Config{StateDir: t.TempDir(), Node: "m1", PCRs: []int{0, 7}}, transport.FromReadWriter(sim))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := tp.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	info, err := tp.NodeInfo()
	if err != nil {
		t.Fatal(err)
	}
	att := tp.Attester()
	probe, err := att.Attest(context.Background(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pcr7 := hex.EncodeToString(probe.PCRs[7])
	wrong := bytes.Clone(probe.PCRs[7])
	wrong[0] ^= 1

	base := minimalConfig()
	cases := []struct {
		name string
		pcrs string
		swap func(*api.UnlockContext)
		msg  string
	}{
		{"no expected PCRs", "", nil, ""},
		{"matching PCR 7", "expectedPCRs: {7: " + pcr7 + "}\n", nil, ""},
		{"other PCR 7 value", "expectedPCRs: {7: " + hex.EncodeToString(wrong) + "}\n", nil, "PCR 7 does not have the expected value"},
		{"PCR outside the quote", "expectedPCRs: {8: " + pcr7 + "}\n", nil, "does not cover expected PCR 8"},
		{"other key", "expectedPCRs: {7: " + pcr7 + "}\n", func(uc *api.UnlockContext) { uc.KeyID = "k20261221-00000000" }, "qualifying data does not match"},
		{"other slot", "expectedPCRs: {7: " + pcr7 + "}\n", func(uc *api.UnlockContext) { uc.SlotID = "tang-1" }, "qualifying data does not match"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := ParseConfig([]byte(base + c.pcrs))
			if err != nil {
				t.Fatal(err)
			}
			e := newEnv(t, func(o *Options) { o.Attestation = cfg.AttestationVerifier() })
			e.chain.set([][]api.SignedRecord{chainWith(t, 3, signers, []api.NodeInfo{info})}, nil)
			var rt http.RoundTripper
			if c.swap != nil {
				rt = e.swapUnlock(c.swap)
			}
			got, err := e.slot(att, rt).Unwrap(context.Background(), e.req(tangslot.AttestTPM), e.wrap(tangslot.AttestTPM, secret), nil)
			if c.msg == "" {
				if err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("unwrap: %v", err)
				}
				return
			}
			if !errors.Is(err, api.ErrDenied) || !strings.Contains(err.Error(), c.msg) {
				t.Fatalf("got %v, want ErrDenied with %q", err, c.msg)
			}
		})
	}
}
