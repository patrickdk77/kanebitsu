package rewrite

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/restmapper"
	k8stesting "k8s.io/client-go/testing"
)

var (
	secretsGVR    = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	configMapsGVR = schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}
)

func object(kind, ns, name string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("v1")
	u.SetKind(kind)
	u.SetNamespace(ns)
	u.SetName(name)
	u.SetResourceVersion("1")
	u.Object["data"] = map[string]any{"k": "dmFsdWU="}
	return u
}

func fakeMapper(t *testing.T) meta.RESTMapper {
	t.Helper()
	dc := kubefake.NewSimpleClientset().Discovery().(*fakediscovery.FakeDiscovery)
	dc.Resources = []*metav1.APIResourceList{{
		GroupVersion: "v1",
		APIResources: []metav1.APIResource{
			{Name: "secrets", SingularName: "secret", Namespaced: true, Kind: "Secret", Verbs: metav1.Verbs{"list", "get", "update"}},
			{Name: "configmaps", SingularName: "configmap", Namespaced: true, Kind: "ConfigMap", Verbs: metav1.Verbs{"list", "get", "update"}},
		},
	}, {
		GroupVersion: "apps/v1",
		APIResources: []metav1.APIResource{
			{Name: "deployments", SingularName: "deployment", Namespaced: true, Kind: "Deployment", Verbs: metav1.Verbs{"list", "get", "update"}},
		},
	}}
	groups, err := restmapper.GetAPIGroupResources(dc)
	if err != nil {
		t.Fatal(err)
	}
	return restmapper.NewDiscoveryRESTMapper(groups)
}

func TestResolve(t *testing.T) {
	m := fakeMapper(t)
	for _, c := range []struct {
		in   string
		want schema.GroupVersionResource
	}{
		{"secrets", secretsGVR},
		{" Secrets ", secretsGVR},
		{"secret", secretsGVR},
		{"deployments.apps", schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}},
		{"deployments.v1.apps", schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}},
	} {
		got, err := Resolve(m, c.in)
		if err != nil || got != c.want {
			t.Errorf("%q: got %v %v, want %v", c.in, got, err, c.want)
		}
	}
	if _, err := Resolve(m, "widgets"); err == nil {
		t.Error("unknown resource resolved")
	}
}

func TestRunRetriesConflicts(t *testing.T) {
	objs := make([]runtime.Object, 0, 17)
	for _, ns := range []string{"default", "kube-system", "team-a"} {
		for i := range 5 {
			objs = append(objs, object("Secret", ns, fmt.Sprintf("s%d", i)))
		}
	}
	objs = append(objs, object("ConfigMap", "default", "cm0"), object("ConfigMap", "team-a", "cm1"))
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), objs...)

	var (
		mu      sync.Mutex
		updates = map[string]int{}
		gets    = map[string]int{}
	)
	conflict := func(name string) error {
		return apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, name, fmt.Errorf("object was modified"))
	}
	dyn.PrependReactor("update", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		obj := action.(k8stesting.UpdateAction).GetObject().(*unstructured.Unstructured)
		key := action.GetResource().Resource + "/" + obj.GetNamespace() + "/" + obj.GetName()
		mu.Lock()
		updates[key]++
		count := updates[key]
		mu.Unlock()
		switch key {
		case "secrets/team-a/s1":
			if count <= 2 {
				return true, nil, conflict(obj.GetName())
			}
		case "secrets/default/s4":
			return true, nil, conflict(obj.GetName())
		case "secrets/kube-system/s2":
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, obj.GetName())
		case "secrets/kube-system/s3":
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, obj.GetName(), fmt.Errorf("no"))
		}
		return false, nil, nil
	})
	dyn.PrependReactor("get", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
		ga := action.(k8stesting.GetAction)
		mu.Lock()
		gets[ga.GetNamespace()+"/"+ga.GetName()]++
		mu.Unlock()
		return false, nil, nil
	})

	results, err := Run(context.Background(), dyn, fakeMapper(t), Options{Resources: []string{"secrets", "configmaps"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results %+v", results)
	}
	s := results[0]
	if s.GVR != secretsGVR || s.Listed != 15 || s.Updated != 12 || s.Gone != 1 || s.Failed != 2 {
		t.Fatalf("secrets %+v", s)
	}
	cm := results[1]
	if cm.GVR != configMapsGVR || cm.Listed != 2 || cm.Updated != 2 || cm.Failed != 0 {
		t.Fatalf("configmaps %+v", cm)
	}
	if updates["secrets/team-a/s1"] != 3 || gets["team-a/s1"] != 2 {
		t.Errorf("team-a/s1: %d updates, %d gets", updates["secrets/team-a/s1"], gets["team-a/s1"])
	}
	if updates["secrets/default/s4"] != 1+DefaultRetries || gets["default/s4"] != DefaultRetries {
		t.Errorf("default/s4: %d updates, %d gets", updates["secrets/default/s4"], gets["default/s4"])
	}
	if updates["secrets/kube-system/s3"] != 1 {
		t.Errorf("forbidden retried: %d", updates["secrets/kube-system/s3"])
	}
	for _, key := range []string{"secrets/default/s0", "configmaps/team-a/cm1"} {
		if updates[key] != 1 {
			t.Errorf("%s updated %d times", key, updates[key])
		}
	}
}

type gatedDyn struct {
	dynamic.Interface
	gate func()
}

func (g gatedDyn) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return gatedNRI{g.Interface.Resource(gvr), g.gate}
}

type gatedNRI struct {
	dynamic.NamespaceableResourceInterface
	gate func()
}

func (g gatedNRI) Namespace(ns string) dynamic.ResourceInterface {
	return gatedRI{g.NamespaceableResourceInterface.Namespace(ns), g.gate}
}

type gatedRI struct {
	dynamic.ResourceInterface
	gate func()
}

func (g gatedRI) Update(ctx context.Context, obj *unstructured.Unstructured, opts metav1.UpdateOptions, sub ...string) (*unstructured.Unstructured, error) {
	g.gate()
	return g.ResourceInterface.Update(ctx, obj, opts, sub...)
}

func TestRunConcurrencyLimit(t *testing.T) {
	objs := make([]runtime.Object, 0, 40)
	for i := range 40 {
		objs = append(objs, object("Secret", "default", fmt.Sprintf("s%02d", i)))
	}
	release := make(chan struct{})
	arrived := make(chan struct{}, 64)
	var inflight, maxFlight atomic.Int32
	dyn := gatedDyn{dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), objs...), func() {
		n := inflight.Add(1)
		for {
			m := maxFlight.Load()
			if n <= m || maxFlight.CompareAndSwap(m, n) {
				break
			}
		}
		arrived <- struct{}{}
		<-release
		inflight.Add(-1)
	}}
	done := make(chan error)
	var results []Result
	go func() {
		var err error
		results, err = Run(context.Background(), dyn, fakeMapper(t), Options{Resources: []string{"secrets"}})
		done <- err
	}()
	for range DefaultWorkers {
		<-arrived
	}
	select {
	case <-arrived:
		t.Error("a fifth update started while four were blocked")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if m := maxFlight.Load(); m != DefaultWorkers {
		t.Errorf("max in flight %d, want %d", m, DefaultWorkers)
	}
	if results[0].Updated != 40 {
		t.Errorf("updated %d of 40", results[0].Updated)
	}
}

func TestRunUnknownResource(t *testing.T) {
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	_, err := Run(context.Background(), dyn, fakeMapper(t), Options{Resources: []string{"widgets"}})
	if err == nil {
		t.Fatal("unknown resource accepted")
	}
}
