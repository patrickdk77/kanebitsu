package source

import (
	"bytes"
	"time"
)

type Entry struct {
	Provider    string    `json:"provider"`
	Region      string    `json:"region,omitempty"`
	Account     string    `json:"account,omitempty"`
	ID          string    `json:"id"`
	Value       []byte    `json:"value,omitempty"`
	VersionID   string    `json:"versionId,omitempty"`
	ObservedAt  time.Time `json:"observedAt"`
	ConfirmedAt time.Time `json:"confirmedAt"`
	Pending     bool      `json:"pending"`
	LimitUntil  time.Time `json:"limitUntil"`
}

type Confirmation struct {
	Provider    string    `json:"provider"`
	Region      string    `json:"region,omitempty"`
	Account     string    `json:"account,omitempty"`
	ID          string    `json:"id"`
	ConfirmedAt time.Time `json:"confirmedAt"`
	Pending     bool      `json:"pending"`
	LimitUntil  time.Time `json:"limitUntil"`
}

type Decision struct {
	Provider       string    `json:"provider"`
	Namespace      string    `json:"namespace"`
	ServiceAccount string    `json:"serviceAccount"`
	Principal      string    `json:"principal"`
	Region         string    `json:"region,omitempty"`
	ID             string    `json:"id"`
	PodUID         string    `json:"podUid,omitempty"`
	At             time.Time `json:"at"`
}

type Snapshot struct {
	Entries   []Entry    `json:"entries"`
	Decisions []Decision `json:"decisions"`
}

type Update struct {
	Entries       []Entry        `json:"entries,omitempty"`
	Confirmations []Confirmation `json:"confirmations,omitempty"`
	Decisions     []Decision     `json:"decisions,omitempty"`
}

type decisionKey struct {
	Provider       string
	Namespace      string
	ServiceAccount string
	Principal      string
	Region         string
	ID             string
	PodUID         string
}

func (e *Entry) key() Ref {
	return Ref{Provider: e.Provider, Region: e.Region, Account: e.Account, ID: e.ID}
}

func (e *Entry) hasValue() bool { return !e.ObservedAt.IsZero() }

func (c Confirmation) entry() Entry {
	return Entry{Provider: c.Provider, Region: c.Region, Account: c.Account, ID: c.ID, ConfirmedAt: c.ConfirmedAt, Pending: c.Pending, LimitUntil: c.LimitUntil}
}

func (d Decision) key() decisionKey {
	return decisionKey{
		Provider:       d.Provider,
		Namespace:      d.Namespace,
		ServiceAccount: d.ServiceAccount,
		Principal:      d.Principal,
		Region:         d.Region,
		ID:             d.ID,
		PodUID:         d.PodUID,
	}
}

func (k decisionKey) decision(at time.Time) Decision {
	return Decision{
		Provider:       k.Provider,
		Namespace:      k.Namespace,
		ServiceAccount: k.ServiceAccount,
		Principal:      k.Principal,
		Region:         k.Region,
		ID:             k.ID,
		PodUID:         k.PodUID,
		At:             at,
	}
}

// mergeEntry applies the peer merge rules: the value with the newer
// observedAt wins, confirmedAt and limitUntil take the later time, and
// pending follows the newer confirmedAt.
func mergeEntry(dst *Entry, src Entry) {
	if newerValue(src, *dst) {
		dst.Value = bytes.Clone(src.Value)
		dst.VersionID = src.VersionID
		dst.ObservedAt = src.ObservedAt
	}
	switch {
	case src.ConfirmedAt.After(dst.ConfirmedAt):
		dst.ConfirmedAt = src.ConfirmedAt
		dst.Pending = src.Pending
	case src.ConfirmedAt.Equal(dst.ConfirmedAt) && !src.ConfirmedAt.IsZero() && src.Pending:
		dst.Pending = true
	}
	if src.LimitUntil.After(dst.LimitUntil) {
		dst.LimitUntil = src.LimitUntil
	}
}

// newerValue breaks observedAt ties by version ID and then by bytes so
// every node settles on the same value whatever order updates arrive in.
func newerValue(a, b Entry) bool {
	if a.ObservedAt.IsZero() {
		return false
	}
	if !a.ObservedAt.Equal(b.ObservedAt) {
		return a.ObservedAt.After(b.ObservedAt)
	}
	if a.VersionID != b.VersionID {
		return a.VersionID > b.VersionID
	}
	return bytes.Compare(a.Value, b.Value) > 0
}

func (a *Agent) applyLocked(u Update) {
	now := a.clock.Now()
	for _, e := range u.Entries {
		a.mergeLocked(a.capTimes(e, now), now)
	}
	for _, c := range u.Confirmations {
		a.mergeLocked(a.capTimes(c.entry(), now), now)
	}
	for _, d := range u.Decisions {
		if d.At.After(now) {
			d.At = now
		}
		if !a.cfg.PerPodAllow {
			d.PodUID = ""
		}
		k := d.key()
		if old, ok := a.decisions[k]; !ok || d.At.After(old) {
			a.decisions[k] = d.At
		}
	}
	a.sweepLocked(now)
}

func (a *Agent) capTimes(e Entry, now time.Time) Entry {
	if e.ObservedAt.After(now) {
		e.ObservedAt = now
	}
	if e.ConfirmedAt.After(now) {
		e.ConfirmedAt = now
	}
	if limit := now.Add(a.cfg.CheckInterval); e.LimitUntil.After(limit) {
		e.LimitUntil = limit
	}
	return e
}

func (a *Agent) mergeLocked(src Entry, now time.Time) {
	k := src.key()
	dst := a.entries[k]
	if dst == nil {
		dst = &Entry{Provider: k.Provider, Region: k.Region, Account: k.Account, ID: k.ID}
		a.entries[k] = dst
	}
	mergeEntry(dst, src)
	a.used[k] = now
}

func (a *Agent) entryUnusedLocked(k Ref, now time.Time) bool {
	return !now.Before(a.used[k].Add(2 * a.cfg.AllowTTL))
}

func (a *Agent) apply(u Update) {
	a.mu.Lock()
	a.applyLocked(u)
	a.mu.Unlock()
}

func (a *Agent) decisionLiveLocked(k decisionKey, now time.Time) bool {
	at, ok := a.decisions[k]
	return ok && now.Before(at.Add(a.cfg.AllowTTL))
}

func (a *Agent) sweepLocked(now time.Time) {
	if now.Before(a.lastSweep.Add(a.cfg.AllowTTL)) {
		return
	}
	a.lastSweep = now
	for k, at := range a.decisions {
		if !now.Before(at.Add(a.cfg.AllowTTL)) {
			delete(a.decisions, k)
		}
	}
	for k := range a.entries {
		if a.entryUnusedLocked(k, now) {
			delete(a.entries, k)
			delete(a.used, k)
		}
	}
}

func (a *Agent) snapshot() Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.clock.Now()
	s := Snapshot{Entries: make([]Entry, 0, len(a.entries)), Decisions: make([]Decision, 0, len(a.decisions))}
	for k, e := range a.entries {
		if a.entryUnusedLocked(k, now) {
			continue
		}
		c := *e
		c.Value = bytes.Clone(e.Value)
		s.Entries = append(s.Entries, c)
	}
	for k, at := range a.decisions {
		if now.Before(at.Add(a.cfg.AllowTTL)) {
			s.Decisions = append(s.Decisions, k.decision(at))
		}
	}
	return s
}
