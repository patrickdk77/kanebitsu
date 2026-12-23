package app

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kmsv2 "k8s.io/apiserver/pkg/storage/value/encrypt/envelope/kmsv2/v2"
	"k8s.io/client-go/discovery"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/patrickdk77/kanebitsu/cli/etcdscan"
)

func TestRewriteCommand(t *testing.T) {
	isolate(t)
	objs := make([]runtime.Object, 0, 6)
	for i := range 6 {
		u := &unstructured.Unstructured{}
		u.SetAPIVersion("v1")
		u.SetKind("Secret")
		u.SetNamespace(fmt.Sprintf("ns%d", i%3))
		u.SetName(fmt.Sprintf("s%d", i))
		objs = append(objs, u)
	}
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), objs...)
	conflicts := 0
	dyn.PrependReactor("update", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		name := a.(k8stesting.UpdateAction).GetObject().(*unstructured.Unstructured).GetName()
		switch name {
		case "s1":
			if conflicts < 3 {
				conflicts++
				return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, name, fmt.Errorf("modified"))
			}
		case "s5":
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, name, fmt.Errorf("modified"))
		}
		return false, nil, nil
	})
	dc := kubefake.NewSimpleClientset().Discovery().(*fakediscovery.FakeDiscovery)
	dc.Resources = []*metav1.APIResourceList{{GroupVersion: "v1", APIResources: []metav1.APIResource{
		{Name: "secrets", Namespaced: true, Kind: "Secret", Verbs: metav1.Verbs{"list", "get", "update"}},
	}}}
	var gotKubeconfig string
	d := Deps{Kube: func(kc string) (dynamic.Interface, discovery.DiscoveryInterface, error) {
		gotKubeconfig = kc
		return dyn, dc, nil
	}}
	r := runCLI(t, d, "rewrite", "--kubeconfig", "/etc/kubernetes/admin.conf")
	if r.code == 0 || !strings.Contains(r.err, "1 objects were not rewritten") {
		t.Fatalf("rewrite: %d %s %s", r.code, r.out, r.err)
	}
	if gotKubeconfig != "/etc/kubernetes/admin.conf" {
		t.Fatalf("kubeconfig %q", gotKubeconfig)
	}
	lines := strings.Split(r.out, "\n")
	if !strings.HasPrefix(lines[1], "secrets") || !reflect.DeepEqual(strings.Fields(lines[1])[1:], []string{"6", "5", "0", "1"}) {
		t.Fatalf("counts line %q in %q", lines[1], r.out)
	}
	if !strings.Contains(r.out, "failed secrets ns2/s5") || conflicts != 3 {
		t.Fatalf("out %q, conflicts %d", r.out, conflicts)
	}

	r = runCLI(t, d, "rewrite", "--resources", "secrets,widgets")
	if r.code == 0 || !strings.Contains(r.err, "widgets") {
		t.Fatalf("unknown resource: %d %s", r.code, r.err)
	}
}

type memEtcd struct{ kvs []etcdscan.KV }

func (m memEtcd) Range(ctx context.Context, from, end string, limit, rev int64) ([]etcdscan.KV, int64, bool, error) {
	var out []etcdscan.KV
	for _, kv := range m.kvs {
		if kv.Key >= from && kv.Key < end {
			out = append(out, kv)
		}
	}
	return out, 7, false, nil
}

type nopCloser struct{ closed *bool }

func (n nopCloser) Close() error { *n.closed = true; return nil }

func TestScanEtcdCommand(t *testing.T) {
	isolate(t)
	enc := func(provider, id string) []byte {
		b, _ := proto.Marshal(&kmsv2.EncryptedObject{KeyID: id, EncryptedData: []byte("x"), EncryptedDEKSource: []byte("d")})
		return append([]byte("k8s:enc:kms:v2:"+provider+":"), b...)
	}
	store := memEtcd{kvs: []etcdscan.KV{
		{Key: "/registry/secrets/a/one", Value: enc("kanebitsu", "k20261221-aaaaaaaa")},
		{Key: "/registry/secrets/a/two", Value: enc("kanebitsu", "k20261101-bbbbbbbb")},
		{Key: "/registry/secrets/b/three", Value: enc("other", "x")},
		{Key: "/registry/secrets/b/four", Value: []byte("k8s\x00raw")},
	}}
	var got EtcdConfig
	closed := false
	d := Deps{Etcd: func(ctx context.Context, c EtcdConfig) (etcdscan.Reader, io.Closer, error) {
		got = c
		return store, nopCloser{&closed}, nil
	}}
	r := runCLI(t, d, "--timeout", "30s", "scan-etcd", "--endpoints", "https://198.51.100.1:2379,https://198.51.100.2:2379", "--cacert", "/pki/ca.crt",
		"--cert", "/pki/c.crt", "--key", "/pki/c.key", "--want", "k20261221-aaaaaaaa")
	if r.code != 1 || !strings.Contains(r.err, "3 objects are not on --want") {
		t.Fatalf("scan: %d %s %s", r.code, r.out, r.err)
	}
	want := EtcdConfig{Endpoints: []string{"https://198.51.100.1:2379", "https://198.51.100.2:2379"}, CACert: "/pki/ca.crt", Cert: "/pki/c.crt", Key: "/pki/c.key", Timeout: 30 * time.Second}
	if !reflect.DeepEqual(got, want) || !closed {
		t.Fatalf("etcd config %+v closed %v", got, closed)
	}
	for _, s := range []string{`secrets: 4 objects`, `k20261221-aaaaaaaa +1\n`, `k20261101-bbbbbbbb +1\n`, `identity +1\n`, `k8s:enc:kms:v2:other +1\n`,
		`/registry/secrets/a/two +k20261101-bbbbbbbb`, `/registry/secrets/b/four +identity`, `/registry/secrets/b/three +k8s:enc:kms:v2:other`} {
		if !regexp.MustCompile(s).MatchString(r.out) {
			t.Errorf("output lacks %q:\n%s", s, r.out)
		}
	}
	if strings.Contains(r.out, "/registry/secrets/a/one") {
		t.Errorf("wanted object listed:\n%s", r.out)
	}

	r = runCLI(t, d, "scan-etcd", "--endpoints", "e", "--want", "k20261221-aaaaaaaa,k20261101-bbbbbbbb,identity")
	if r.code != 1 || !strings.HasSuffix(r.err, ": 1 object is not on --want\n") {
		t.Fatalf("one object not wanted: %d %q", r.code, r.err)
	}
	r = runCLI(t, d, "scan-etcd", "--endpoints", "e", "--want", "k20261221-aaaaaaaa,k20261101-bbbbbbbb,identity", "--want", "k8s:enc:kms:v2:other")
	if r.code != 0 || !strings.Contains(r.out, "every object is on --want") {
		t.Fatalf("all wanted: %d %s %s", r.code, r.out, r.err)
	}
	r = runCLI(t, d, "scan-etcd", "--endpoints", "e", "--provider", "other")
	if r.code != 0 || !regexp.MustCompile(`\n +x +1\n`).MatchString(r.out) || !regexp.MustCompile(`k8s:enc:kms:v2:kanebitsu +2\n`).MatchString(r.out) {
		t.Fatalf("other provider: %d %s %s", r.code, r.out, r.err)
	}
}
