package source

import (
	"context"
	"testing"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
)

func ptr[T any](v T) *T { return &v }

func TestSlicePeers(t *testing.T) {
	es := &discoveryv1.EndpointSlice{
		Ports: []discoveryv1.EndpointPort{
			{Name: ptr("metrics"), Port: ptr(int32(9090))},
			{Name: ptr("peer"), Port: ptr(int32(8443))},
		},
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"198.51.100.1"}, NodeName: ptr("n1"), Conditions: discoveryv1.EndpointConditions{Ready: ptr(true)}},
			{Addresses: []string{"198.51.100.2"}, NodeName: ptr("n2"), Conditions: discoveryv1.EndpointConditions{Ready: ptr(false)}},
			{Addresses: []string{"198.51.100.3"}, NodeName: ptr("n3"), Conditions: discoveryv1.EndpointConditions{Terminating: ptr(true)}},
			{Addresses: []string{"2001:db8::4"}, NodeName: ptr("n4")},
			{NodeName: ptr("n5")},
		},
	}
	got := slicePeers(es, "peer")
	want := []peer{
		{addr: "198.51.100.1:8443", node: "n1", ready: true},
		{addr: "198.51.100.2:8443", node: "n2", ready: false},
		{addr: "[2001:db8::4]:8443", node: "n4", ready: true},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("peer %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if first := slicePeers(es, ""); first[0].addr != "198.51.100.1:9090" {
		t.Fatalf("without a port name the first port is used: %+v", first)
	}
	if none := slicePeers(es, "missing"); len(none) != 0 {
		t.Fatalf("unknown port name: %+v", none)
	}
}

func TestPeerSetOthers(t *testing.T) {
	s := newPeerSet("n1")
	s.set("a", []peer{{addr: "198.51.100.1:1", node: "n1", ready: true}, {addr: "198.51.100.3:1", node: "n3", ready: false}})
	s.set("b", []peer{{addr: "198.51.100.2:1", node: "n2", ready: true}, {addr: "198.51.100.3:1", node: "n3", ready: false}})
	got := s.others()
	if len(got) != 2 || got[0].node != "n2" || got[1].node != "n3" {
		t.Fatalf("others = %+v", got)
	}
	s.set("b", nil)
	if got := s.others(); len(got) != 1 || got[0].node != "n3" {
		t.Fatalf("after delete: %+v", got)
	}
}

func TestDiscoveryWatch(t *testing.T) {
	kube := fake.NewClientset(endpointSlice("peers-1", "node-b", "198.51.100.2", 8443))
	watching := make(chan struct{})
	kube.PrependWatchReactor("endpointslices", func(k8stesting.Action) (bool, watch.Interface, error) {
		select {
		case <-watching:
		default:
			close(watching)
		}
		return false, nil, nil
	})
	certFile, keyFile, caFile := newPKI(t, "ca").files(t, DefaultPeerName)
	e := newEnv(t, func(c *Config) {
		c.TLSCertFile, c.TLSKeyFile, c.TLSCAFile = certFile, keyFile, caFile
		c.NodeName = "node-a"
		c.Namespace = "kanebitsu"
		c.PeerService = "kanebitsu-peers"
		c.PeerPortName = "peer"
		c.KubeClient = kube
	})
	synced, err := e.a.startDiscovery()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !cache.WaitForCacheSync(ctx.Done(), synced) {
		t.Fatal("cache did not sync")
	}
	if got := e.a.peers.others(); len(got) != 1 || got[0].addr != "198.51.100.2:8443" {
		t.Fatalf("initial peers = %+v", got)
	}
	select {
	case <-watching:
	case <-ctx.Done():
		t.Fatal("informer never started its watch")
	}

	slices := kube.DiscoveryV1().EndpointSlices("kanebitsu")
	if _, err := slices.Create(ctx, endpointSlice("peers-2", "node-c", "198.51.100.3", 8443), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	self := endpointSlice("peers-3", "node-a", "198.51.100.1", 8443)
	if _, err := slices.Create(ctx, self, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	foreign := endpointSlice("other-1", "node-d", "198.51.100.4", 8443)
	foreign.Labels[discoveryv1.LabelServiceName] = "something-else"
	if _, err := slices.Create(ctx, foreign, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitPeers(t, e.a, []string{"198.51.100.2:8443", "198.51.100.3:8443"})

	if err := slices.Delete(ctx, "peers-1", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitPeers(t, e.a, []string{"198.51.100.3:8443"})
}

func waitPeers(t *testing.T, a *Agent, want []string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := a.peers.others()
		ok := len(got) == len(want)
		for i := 0; ok && i < len(want); i++ {
			ok = got[i].addr == want[i]
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("peers = %+v, want %v", got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
