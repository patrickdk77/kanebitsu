package source

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

type peer struct {
	addr  string
	node  string
	ready bool
}

// peerSet holds the endpoints of the peer Service, per EndpointSlice.
type peerSet struct {
	self string

	mu     sync.Mutex
	slices map[string][]peer
}

func newPeerSet(self string) *peerSet {
	return &peerSet{self: self, slices: map[string][]peer{}}
}

func (s *peerSet) set(name string, peers []peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if peers == nil {
		delete(s.slices, name)
		return
	}
	s.slices[name] = peers
}

// others lists every peer except this node, ready ones first, without
// duplicates across slices.
func (s *peerSet) others() []peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	var out []peer
	for _, ps := range s.slices {
		for _, p := range ps {
			if s.self != "" && p.node == s.self {
				continue
			}
			if seen[p.addr] {
				continue
			}
			seen[p.addr] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ready != out[j].ready {
			return out[i].ready
		}
		return out[i].addr < out[j].addr
	})
	return out
}

func slicePeers(es *discoveryv1.EndpointSlice, portName string) []peer {
	var port int32
	for _, p := range es.Ports {
		if p.Port == nil {
			continue
		}
		name := ""
		if p.Name != nil {
			name = *p.Name
		}
		if portName == "" || name == portName {
			port = *p.Port
			break
		}
	}
	if port == 0 {
		return []peer{}
	}
	out := []peer{}
	for _, ep := range es.Endpoints {
		if len(ep.Addresses) == 0 {
			continue
		}
		if ep.Conditions.Terminating != nil && *ep.Conditions.Terminating {
			continue
		}
		p := peer{
			addr:  net.JoinHostPort(ep.Addresses[0], strconv.Itoa(int(port))),
			ready: ep.Conditions.Ready == nil || *ep.Conditions.Ready,
		}
		if ep.NodeName != nil {
			p.node = *ep.NodeName
		}
		out = append(out, p)
	}
	return out
}

func kubeClient(kubeconfig string) (kubernetes.Interface, error) {
	var cfg *rest.Config
	var err error
	if kubeconfig != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
	} else {
		cfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, fmt.Errorf("source: kubernetes client config: %w", err)
	}
	return kubernetes.NewForConfig(cfg)
}

func (a *Agent) startDiscovery() (cache.InformerSynced, error) {
	cs := a.cfg.KubeClient
	if cs == nil {
		var err error
		if cs, err = kubeClient(a.cfg.Kubeconfig); err != nil {
			return nil, err
		}
	}
	selector := discoveryv1.LabelServiceName + "=" + a.cfg.PeerService
	factory := informers.NewSharedInformerFactoryWithOptions(cs, 0,
		informers.WithNamespace(a.cfg.Namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) { o.LabelSelector = selector }))
	inf := factory.Discovery().V1().EndpointSlices().Informer()
	_, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    a.onSlice,
		UpdateFunc: func(_, obj any) { a.onSlice(obj) },
		DeleteFunc: a.onSliceDelete,
	})
	if err != nil {
		return nil, fmt.Errorf("source: endpointslice handler: %w", err)
	}
	factory.Start(a.ctx.Done())
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		<-a.ctx.Done()
		factory.Shutdown()
	}()
	return inf.HasSynced, nil
}

func (a *Agent) onSlice(obj any) {
	es, ok := obj.(*discoveryv1.EndpointSlice)
	if !ok || es.Labels[discoveryv1.LabelServiceName] != a.cfg.PeerService {
		return
	}
	a.peers.set(es.Name, slicePeers(es, a.cfg.PeerPortName))
}

func (a *Agent) onSliceDelete(obj any) {
	if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = d.Obj
	}
	if es, ok := obj.(*discoveryv1.EndpointSlice); ok {
		a.peers.set(es.Name, nil)
	}
}

func waitSynced(ctx context.Context, synced cache.InformerSynced) bool {
	return cache.WaitForCacheSync(ctx.Done(), synced)
}
