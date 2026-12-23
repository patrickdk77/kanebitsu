package etcdscan

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"google.golang.org/protobuf/proto"
	kmsv2 "k8s.io/apiserver/pkg/storage/value/encrypt/envelope/kmsv2/v2"
)

func kmsValue(t *testing.T, provider, keyID string) []byte {
	t.Helper()
	b, err := proto.Marshal(&kmsv2.EncryptedObject{
		EncryptedData:          []byte("ciphertext:with:colons"),
		KeyID:                  keyID,
		EncryptedDEKSource:     []byte("dek"),
		EncryptedDEKSourceType: kmsv2.EncryptedDEKSourceType_HKDF_SHA256_XNONCE_AES_GCM_SEED,
		Annotations:            map[string][]byte{"kanebitsu.example/v": []byte("1")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(KMSv2Prefix+provider+":"), b...)
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name  string
		value []byte
		want  string
		err   bool
	}{
		{"own provider", kmsValue(t, "kanebitsu", "k20261221-3fa9c1d2"), "k20261221-3fa9c1d2", false},
		{"other kms v2 provider", kmsValue(t, "vault", "transit-7"), "k8s:enc:kms:v2:vault", false},
		{"provider name prefix", kmsValue(t, "kanebitsu2", "k1"), "k8s:enc:kms:v2:kanebitsu2", false},
		{"aescbc", []byte("k8s:enc:aescbc:v1:key1:\x01\x02:\x03"), "k8s:enc:aescbc:v1:key1", false},
		{"kms v1", []byte("k8s:enc:kms:v1:old:\x00\x10"), "k8s:enc:kms:v1:old", false},
		{"protobuf plaintext", []byte("k8s\x00\x0a\x0c\x0a\x02v1\x12\x06Secret"), Identity, false},
		{"json plaintext", []byte(`{"kind":"Secret"}`), Identity, false},
		{"broken protobuf", append([]byte(KMSv2Prefix+"kanebitsu:"), 0x0a, 0xff), Invalid, true},
		{"no key ID", append([]byte(KMSv2Prefix+"kanebitsu:"), 0x0a, 0x01, 0x41), Invalid, true},
		{"short prefix", []byte("k8s:enc:aescbc"), Invalid, false},
	}
	for _, c := range cases {
		got, err := Classify(c.value, "kanebitsu")
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%s: got %q, %v; want %q, err %v", c.name, got, err, c.want, c.err)
		}
	}
}

type fakeEtcd struct {
	kvs   []KV
	calls []string
	revs  []int64
}

func (f *fakeEtcd) Range(ctx context.Context, from, end string, limit, rev int64) ([]KV, int64, bool, error) {
	f.calls = append(f.calls, from)
	f.revs = append(f.revs, rev)
	var out []KV
	for _, kv := range f.kvs {
		if kv.Key >= from && kv.Key < end {
			out = append(out, kv)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	more := false
	if int64(len(out)) > limit {
		out, more = out[:limit], true
	}
	return out, 42, more, nil
}

func TestScan(t *testing.T) {
	f := &fakeEtcd{kvs: []KV{
		{"/registry/secrets/default/a", kmsValue(t, "kanebitsu", "k-new")},
		{"/registry/secrets/default/b", kmsValue(t, "kanebitsu", "k-new")},
		{"/registry/secrets/default/c", kmsValue(t, "kanebitsu", "k-old")},
		{"/registry/secrets/kube-system/d", []byte("k8s\x00plain")},
		{"/registry/secrets/kube-system/e", []byte("k8s:enc:aescbc:v1:key1:xyz")},
		{"/registry/secrets/team/f", kmsValue(t, "kanebitsu", "k-new")},
		{"/registry/secretsx/default/z", kmsValue(t, "kanebitsu", "k-x")},
		{"/registry/configmaps/default/cm", []byte("k8s\x00plain")},
		{"/registry/serviceaccounts/default/sa", []byte("k8s\x00plain")},
	}}
	rep, err := Scan(context.Background(), f, Options{Resources: []string{"secrets", "configmaps"}, Want: []string{"k-new"}, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Resources) != 2 {
		t.Fatalf("resources %+v", rep.Resources)
	}
	s := rep.Resources[0]
	wantCounts := map[string]int{"k-new": 3, "k-old": 1, Identity: 1, "k8s:enc:aescbc:v1:key1": 1}
	if s.Total != 6 || !reflect.DeepEqual(s.Counts, wantCounts) {
		t.Fatalf("secrets %+v", s)
	}
	if got := s.SortedIDs(); !reflect.DeepEqual(got, []string{"identity", "k-new", "k-old", "k8s:enc:aescbc:v1:key1"}) {
		t.Fatalf("sorted %v", got)
	}
	if cm := rep.Resources[1]; cm.Total != 1 || cm.Counts[Identity] != 1 {
		t.Fatalf("configmaps %+v", cm)
	}
	notWanted := make([]string, 0, len(rep.NotWanted))
	for _, o := range rep.NotWanted {
		notWanted = append(notWanted, o.Key+"="+o.KeyID)
	}
	want := []string{
		"/registry/secrets/default/c=k-old",
		"/registry/secrets/kube-system/d=identity",
		"/registry/secrets/kube-system/e=k8s:enc:aescbc:v1:key1",
		"/registry/configmaps/default/cm=identity",
	}
	if !reflect.DeepEqual(notWanted, want) {
		t.Fatalf("not wanted %v", notWanted)
	}
	if len(f.calls) < 4 || f.calls[1] != "/registry/secrets/default/b\x00" {
		t.Fatalf("pagination calls %q", f.calls)
	}
	for i, r := range f.revs {
		if i > 0 && r != 42 {
			t.Fatalf("call %d not pinned to the first revision: %v", i, f.revs)
		}
	}
	if rep.Revision != 42 {
		t.Fatalf("revision %d", rep.Revision)
	}
}

func TestScanWithoutWant(t *testing.T) {
	f := &fakeEtcd{kvs: []KV{{"/registry/secrets/default/a", []byte("k8s\x00plain")}}}
	rep, err := Scan(context.Background(), f, Options{Resources: []string{"/secrets/"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.NotWanted) != 0 || rep.Resources[0].Counts[Identity] != 1 || !strings.HasSuffix(rep.Resources[0].Prefix, "/registry/secrets/") {
		t.Fatalf("report %+v", rep)
	}
}

type deadlineKV struct {
	clientv3.KV
	deadline bool
	opts     int
}

func (d *deadlineKV) Get(ctx context.Context, key string, opts ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	_, d.deadline = ctx.Deadline()
	d.opts = len(opts)
	return &clientv3.GetResponse{Header: &etcdserverpb.ResponseHeader{Revision: 9}, More: true,
		Kvs: []*mvccpb.KeyValue{{Key: []byte(key + "x"), Value: []byte("v")}}}, nil
}

func TestEtcdReader(t *testing.T) {
	kv := &deadlineKV{}
	kvs, rev, more, err := NewReader(kv, time.Minute).Range(context.Background(), "/registry/secrets/", "/registry/secrets0", 10, 5)
	if err != nil || !kv.deadline || kv.opts != 3 || rev != 9 || !more || len(kvs) != 1 || kvs[0].Key != "/registry/secrets/x" {
		t.Fatalf("range: %v %v deadline %v opts %d rev %d", kvs, err, kv.deadline, kv.opts, rev)
	}
	if _, _, _, err = NewReader(kv, 0).Range(context.Background(), "a", "b", 10, 0); err != nil {
		t.Fatal(err)
	}
	if kv.deadline || kv.opts != 2 {
		t.Fatalf("no timeout: deadline %v opts %d", kv.deadline, kv.opts)
	}
}
