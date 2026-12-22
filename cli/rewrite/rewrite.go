package rewrite

import (
	"context"
	"fmt"
	"strings"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

const (
	DefaultWorkers  = 4
	DefaultRetries  = 5
	DefaultPageSize = 500
)

type Options struct {
	Resources []string
	Workers   int
	Retries   int
	PageSize  int64
}

type Result struct {
	Resource string
	GVR      schema.GroupVersionResource
	Listed   int
	Updated  int
	Gone     int
	Failed   int
	Errors   []string
}

func Resolve(mapper meta.RESTMapper, name string) (schema.GroupVersionResource, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return schema.GroupVersionResource{}, fmt.Errorf("empty resource name")
	}
	full, gr := schema.ParseResourceArg(name)
	if full != nil {
		if gvr, err := mapper.ResourceFor(*full); err == nil {
			return gvr, nil
		}
	}
	return mapper.ResourceFor(gr.WithVersion(""))
}

func Run(ctx context.Context, dyn dynamic.Interface, mapper meta.RESTMapper, opts Options) ([]Result, error) {
	if opts.Workers <= 0 {
		opts.Workers = DefaultWorkers
	}
	if opts.Retries <= 0 {
		opts.Retries = DefaultRetries
	}
	if opts.PageSize <= 0 {
		opts.PageSize = DefaultPageSize
	}
	var results []Result
	for _, name := range opts.Resources {
		gvr, err := Resolve(mapper, name)
		if err != nil {
			return results, fmt.Errorf("%s: %w", name, err)
		}
		r, err := runResource(ctx, dyn.Resource(gvr), opts)
		r.Resource = name
		r.GVR = gvr
		results = append(results, r)
		if err != nil {
			return results, fmt.Errorf("%s: %w", name, err)
		}
	}
	return results, nil
}

func runResource(ctx context.Context, rc dynamic.NamespaceableResourceInterface, opts Options) (Result, error) {
	var (
		res  Result
		mu   sync.Mutex
		wg   sync.WaitGroup
		work = make(chan unstructured.Unstructured)
	)
	for range opts.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range work {
				outcome, err := updateOne(ctx, rc, obj, opts.Retries)
				mu.Lock()
				switch outcome {
				case updated:
					res.Updated++
				case gone:
					res.Gone++
				default:
					res.Failed++
					res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", objName(obj), err))
				}
				mu.Unlock()
			}
		}()
	}
	var listErr error
	cont := ""
pages:
	for {
		list, err := rc.Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{Limit: opts.PageSize, Continue: cont})
		if err != nil {
			listErr = err
			break
		}
		for _, obj := range list.Items {
			select {
			case work <- obj:
				mu.Lock()
				res.Listed++
				mu.Unlock()
			case <-ctx.Done():
				listErr = ctx.Err()
				break pages
			}
		}
		cont = list.GetContinue()
		if cont == "" {
			break
		}
	}
	close(work)
	wg.Wait()
	return res, listErr
}

type outcome int

const (
	failed outcome = iota
	updated
	gone
)

func updateOne(ctx context.Context, rc dynamic.NamespaceableResourceInterface, obj unstructured.Unstructured, retries int) (outcome, error) {
	ri := rc.Namespace(obj.GetNamespace())
	cur := &obj
	var err error
	for attempt := 0; ; attempt++ {
		_, err = ri.Update(ctx, cur, metav1.UpdateOptions{})
		switch {
		case err == nil:
			return updated, nil
		case apierrors.IsNotFound(err):
			return gone, nil
		case !apierrors.IsConflict(err):
			return failed, err
		}
		if attempt >= retries {
			return failed, err
		}
		cur, err = ri.Get(ctx, obj.GetName(), metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return gone, nil
		}
		if err != nil {
			return failed, err
		}
	}
}

func objName(obj unstructured.Unstructured) string {
	if ns := obj.GetNamespace(); ns != "" {
		return ns + "/" + obj.GetName()
	}
	return obj.GetName()
}
