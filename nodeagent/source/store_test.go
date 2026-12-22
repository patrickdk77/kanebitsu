package source

import (
	"testing"
	"time"
)

func TestMergeRules(t *testing.T) {
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	base := Entry{
		Provider: "aws", Region: "r", ID: "s",
		Value: []byte("old"), VersionID: "v1", ObservedAt: at(10),
		ConfirmedAt: at(20), Pending: false, LimitUntil: at(80),
	}
	cases := []struct {
		name string
		src  Entry
		want Entry
	}{
		{
			name: "newer observedAt wins the value",
			src:  Entry{Value: []byte("new"), VersionID: "v2", ObservedAt: at(11)},
			want: Entry{Value: []byte("new"), VersionID: "v2", ObservedAt: at(11), ConfirmedAt: at(20), LimitUntil: at(80)},
		},
		{
			name: "older observedAt loses the value",
			src:  Entry{Value: []byte("stale"), VersionID: "v0", ObservedAt: at(9), ConfirmedAt: at(30), LimitUntil: at(90)},
			want: Entry{Value: []byte("old"), VersionID: "v1", ObservedAt: at(10), ConfirmedAt: at(30), LimitUntil: at(90)},
		},
		{
			name: "confirmation without value keeps the value",
			src:  Entry{ConfirmedAt: at(25), Pending: true},
			want: Entry{Value: []byte("old"), VersionID: "v1", ObservedAt: at(10), ConfirmedAt: at(25), Pending: true, LimitUntil: at(80)},
		},
		{
			name: "older confirmation keeps confirmedAt and pending, later limit wins",
			src:  Entry{ConfirmedAt: at(15), Pending: true, LimitUntil: at(100)},
			want: Entry{Value: []byte("old"), VersionID: "v1", ObservedAt: at(10), ConfirmedAt: at(20), Pending: false, LimitUntil: at(100)},
		},
		{
			name: "earlier limit loses",
			src:  Entry{ConfirmedAt: at(21), LimitUntil: at(70)},
			want: Entry{Value: []byte("old"), VersionID: "v1", ObservedAt: at(10), ConfirmedAt: at(21), LimitUntil: at(80)},
		},
		{
			name: "observedAt tie breaks by version id",
			src:  Entry{Value: []byte("tie"), VersionID: "v9", ObservedAt: at(10)},
			want: Entry{Value: []byte("tie"), VersionID: "v9", ObservedAt: at(10), ConfirmedAt: at(20), LimitUntil: at(80)},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dst := base
			mergeEntry(&dst, c.src)
			if string(dst.Value) != string(c.want.Value) || dst.VersionID != c.want.VersionID ||
				!dst.ObservedAt.Equal(c.want.ObservedAt) || !dst.ConfirmedAt.Equal(c.want.ConfirmedAt) ||
				dst.Pending != c.want.Pending || !dst.LimitUntil.Equal(c.want.LimitUntil) {
				t.Fatalf("got %+v\nwant %+v", dst, c.want)
			}
		})
	}
}

func TestMergePendingFollowsNewerConfirmation(t *testing.T) {
	a := Entry{ConfirmedAt: t0, Pending: true}
	mergeEntry(&a, Entry{ConfirmedAt: t0.Add(time.Second), Pending: false})
	if a.Pending {
		t.Fatal("newer confirmation without pending must clear pending")
	}
	mergeEntry(&a, Entry{ConfirmedAt: t0, Pending: true})
	if a.Pending {
		t.Fatal("older pending confirmation must not set pending")
	}
}

func TestMergeOrderIndependent(t *testing.T) {
	updates := []Entry{
		{Value: []byte("a"), VersionID: "v1", ObservedAt: t0, ConfirmedAt: t0},
		{ConfirmedAt: t0.Add(3 * time.Second), Pending: true},
		{Value: []byte("b"), VersionID: "v2", ObservedAt: t0.Add(2 * time.Second), ConfirmedAt: t0.Add(2 * time.Second), LimitUntil: t0.Add(time.Minute)},
		{ConfirmedAt: t0.Add(time.Second), LimitUntil: t0.Add(2 * time.Minute)},
	}
	var first *Entry
	perms := [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 0, 3, 1}, {1, 3, 0, 2}}
	for _, p := range perms {
		var e Entry
		for _, i := range p {
			mergeEntry(&e, updates[i])
		}
		if first == nil {
			first = &e
			continue
		}
		if string(e.Value) != string(first.Value) || e.VersionID != first.VersionID || !e.ConfirmedAt.Equal(first.ConfirmedAt) ||
			e.Pending != first.Pending || !e.LimitUntil.Equal(first.LimitUntil) || !e.ObservedAt.Equal(first.ObservedAt) {
			t.Fatalf("order %v gave %+v, first gave %+v", p, e, *first)
		}
	}
	if string(first.Value) != "b" || !first.Pending || !first.LimitUntil.Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("merged entry %+v", *first)
	}
}

func TestDecisionMerge(t *testing.T) {
	e := newEnv(t, nil)
	k := decisionKey{Provider: "aws", Namespace: "ns", ServiceAccount: "sa", Principal: "role", Region: "r", ID: "s"}
	e.a.apply(Update{Decisions: []Decision{k.decision(t0.Add(-time.Minute))}})
	e.a.apply(Update{Decisions: []Decision{k.decision(t0.Add(-2 * time.Minute))}})
	if got := e.a.decisions[k]; !got.Equal(t0.Add(-time.Minute)) {
		t.Fatalf("later decision must win, got %v", got)
	}
	e.a.apply(Update{Decisions: []Decision{k.decision(t0.Add(time.Hour))}})
	if got := e.a.decisions[k]; !got.Equal(t0) {
		t.Fatalf("decision from the future must be capped at now, got %v", got)
	}
	withUID := k
	withUID.PodUID = "u1"
	e.a.apply(Update{Decisions: []Decision{withUID.decision(t0)}})
	if _, ok := e.a.decisions[withUID]; ok {
		t.Fatal("pod UID must be dropped without PerPodAllow")
	}
	e.clock.Advance(6 * time.Minute)
	e.a.apply(Update{})
	if len(e.a.decisions) != 0 {
		t.Fatalf("expired decisions not swept: %v", e.a.decisions)
	}
	if s := e.a.snapshot(); len(s.Decisions) != 0 {
		t.Fatalf("snapshot carries expired decisions: %+v", s.Decisions)
	}
}
