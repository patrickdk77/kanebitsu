package etcdscan

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/proto"
	kmsv2 "k8s.io/apiserver/pkg/storage/value/encrypt/envelope/kmsv2/v2"
)

const (
	EncPrefix       = "k8s:enc:"
	KMSv2Prefix     = "k8s:enc:kms:v2:"
	Identity        = "identity"
	Invalid         = "invalid"
	DefaultProvider = "kanebitsu"
	DefaultPageSize = 500
)

type KV struct {
	Key   string
	Value []byte
}

type Reader interface {
	Range(ctx context.Context, from, end string, limit, rev int64) (kvs []KV, revision int64, more bool, err error)
}

type etcdReader struct {
	kv      clientv3.KV
	timeout time.Duration
}

func NewReader(kv clientv3.KV, timeout time.Duration) Reader {
	return etcdReader{kv: kv, timeout: timeout}
}

func (r etcdReader) Range(ctx context.Context, from, end string, limit, rev int64) ([]KV, int64, bool, error) {
	if r.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.timeout)
		defer cancel()
	}
	opts := []clientv3.OpOption{clientv3.WithRange(end), clientv3.WithLimit(limit)}
	if rev > 0 {
		opts = append(opts, clientv3.WithRev(rev))
	}
	resp, err := r.kv.Get(ctx, from, opts...)
	if err != nil {
		return nil, 0, false, err
	}
	kvs := make([]KV, len(resp.Kvs))
	for i, kv := range resp.Kvs {
		kvs[i] = KV{Key: string(kv.Key), Value: kv.Value}
	}
	return kvs, resp.Header.Revision, resp.More, nil
}

func Classify(value []byte, provider string) (string, error) {
	if !bytes.HasPrefix(value, []byte(EncPrefix)) {
		return Identity, nil
	}
	own := KMSv2Prefix + provider + ":"
	if bytes.HasPrefix(value, []byte(own)) {
		var eo kmsv2.EncryptedObject
		if err := proto.Unmarshal(value[len(own):], &eo); err != nil {
			return Invalid, fmt.Errorf("EncryptedObject: %w", err)
		}
		if eo.KeyID == "" {
			return Invalid, fmt.Errorf("EncryptedObject has no key ID")
		}
		return eo.KeyID, nil
	}
	return transformerPrefix(value), nil
}

func transformerPrefix(value []byte) string {
	colons := 0
	for i, c := range value {
		if c == ':' {
			colons++
			if colons == 5 {
				return string(value[:i])
			}
		}
	}
	return Invalid
}

type Options struct {
	Resources []string
	Provider  string
	Want      []string
	PageSize  int64
}

type Object struct {
	Resource string
	Key      string
	KeyID    string
	Err      string
}

type ResourceReport struct {
	Resource string
	Prefix   string
	Total    int
	Counts   map[string]int
}

type Report struct {
	Revision  int64
	Resources []ResourceReport
	NotWanted []Object
}

func (r ResourceReport) SortedIDs() []string {
	ids := make([]string, 0, len(r.Counts))
	for id := range r.Counts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func Scan(ctx context.Context, r Reader, opts Options) (*Report, error) {
	if opts.Provider == "" {
		opts.Provider = DefaultProvider
	}
	if opts.PageSize <= 0 {
		opts.PageSize = DefaultPageSize
	}
	want := map[string]bool{}
	for _, w := range opts.Want {
		want[w] = true
	}
	rep := &Report{}
	for _, res := range opts.Resources {
		res = strings.Trim(strings.TrimSpace(res), "/")
		prefix := "/registry/" + res + "/"
		rr := ResourceReport{Resource: res, Prefix: prefix, Counts: map[string]int{}}
		end := clientv3.GetPrefixRangeEnd(prefix)
		from := prefix
		for {
			kvs, rev, more, err := r.Range(ctx, from, end, opts.PageSize, rep.Revision)
			if err != nil {
				return rep, fmt.Errorf("%s: %w", prefix, err)
			}
			if rep.Revision == 0 {
				rep.Revision = rev
			}
			for _, kv := range kvs {
				id, cerr := Classify(kv.Value, opts.Provider)
				rr.Total++
				rr.Counts[id]++
				if len(want) > 0 && !want[id] {
					o := Object{Resource: res, Key: kv.Key, KeyID: id}
					if cerr != nil {
						o.Err = cerr.Error()
					}
					rep.NotWanted = append(rep.NotWanted, o)
				}
			}
			if !more || len(kvs) == 0 {
				break
			}
			from = kvs[len(kvs)-1].Key + "\x00"
		}
		rep.Resources = append(rep.Resources, rr)
	}
	return rep, nil
}
