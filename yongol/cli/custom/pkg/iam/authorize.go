package iam

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"
)

type request struct {
	RequestID    string   `json:"request_id"`
	Actor        string   `json:"actor"`
	Grantor      string   `json:"grantor,omitempty"`
	Session      string   `json:"session"`
	Resource     string   `json:"resource"`
	Action       string   `json:"action"`
	Paths        []string `json:"paths"`
	ConditionsOK *bool    `json:"conditions_ok"`
}

func (r request) valid() bool {
	if localPageAlias(r.Resource, r.Action) {
		return false
	}
	if r.Grantor != "" && !human(r.Grantor) {
		return false
	}
	if !key(r.RequestID) || !key(r.Actor) || !key(r.Resource) || !key(r.Action) || !key(r.Session) {
		return false
	}
	for _, p := range r.Paths {
		if !validPath(p) {
			return false
		}
	}
	return true
}
func (r request) within(d delegation) bool {
	if len(d.Paths) == 0 {
		return true
	}
	if len(r.Paths) == 0 {
		return false
	}
	for _, p := range r.Paths {
		if !slices.Contains(d.Paths, p) {
			return false
		}
	}
	return true
}

// A grant is evaluated as one record. Never combine scope, time and authority across grants.
func (r request) observations(x state, at time.Time) (facts, string) {
	a, t := x.person(r.Actor), x.target(r.Resource)
	defined := slices.ContainsFunc(x.Policies, func(q policy) bool { return q.Resource == r.Resource && q.Action == r.Action })
	localView := r.localRegistryView(x)
	f := facts{
		Known:  a.ID != "" && t.ID != "" && (defined || localView) && r.ConditionsOK != nil,
		Active: a.Active, ResourceActive: t.Active, Direct: x.direct(a, r.Resource, r.Action) || localView,
		ConditionsOK: r.ConditionsOK != nil && *r.ConditionsOK,
	}
	var grantor string
	for _, d := range x.Delegations {
		if d.Grantee != a.ID || d.Resource != t.ID || d.Action != r.Action {
			continue
		}
		deadline, err := time.Parse(time.RFC3339, d.ExpiresAt)
		f.Delegated = d.Active
		f.ScopeOK = r.within(d)
		f.SessionOK = d.Session == r.Session
		f.TimeOK = err == nil && at.Before(deadline)
		f.DelegatorOK = x.direct(x.person(d.Grantor), r.Resource, r.Action) && (!gatewayRoute(r.Resource) && r.Grantor == "" || r.Grantor == d.Grantor)
		grantor = d.Grantor
		if f.Delegated && f.SessionOK {
			break
		}
	}
	return f, grantor
}

func callerService(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	cert := r.TLS.VerifiedChains[0][0]
	id := cert.Subject.CommonName
	if !key(id) || !slices.Contains(cert.DNSNames, id) {
		return ""
	}
	return id
}

func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.Path != "/v1/authorize" || r.URL.RawQuery != "" {
		w.WriteHeader(400)
		return
	}
	caller := callerService(r)
	if caller == "" {
		w.WriteHeader(403)
		return
	}
	if mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type")); e != nil || mt != "application/json" {
		w.WriteHeader(415)
		return
	}
	var req request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !req.valid() {
		w.WriteHeader(400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	defer tx.Rollback()
	x, e := read(ctx, tx, false)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	if t := x.target(req.Resource); t.Service != caller || (caller == "tongmun") != gatewayRoute(req.Resource) {
		w.WriteHeader(403)
		return
	}
	now := time.Now().UTC()
	f, grantor := req.observations(x, now)
	if s.registration != nil && req.Resource == "route/"+s.registration.name {
		f.ConditionsOK = f.ConditionsOK && s.registration.active(ctx)
	}
	if caller == "trman" {
		ok, err := req.taskScope(ctx, tx)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		f.ConditionsOK = f.ConditionsOK && ok && x.person(req.Actor).Kind == "tomun"
		f.Delegated = false
	}
	decision, trace, e := decide(f)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	entry := event{At: now, RequestID: req.RequestID, Actor: req.Actor, Resource: req.Resource, Action: req.Action, Version: x.Version, Decision: decision, Trace: trace}
	if grantor != "" {
		entry.Trace = append(entry.Trace, "위임자 "+grantor)
	}
	if entry.save(ctx, tx) != nil || tx.Commit() != nil {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	result := map[string]any{"request_id": req.RequestID, "decision": decision, "version": entry.Version, "trace": trace}
	if caller == "tongmun" && decision == "allow" {
		until := req.deadline(x, now, f.Direct)
		if !until.After(time.Now()) {
			w.WriteHeader(503)
			return
		}
		result["valid_until"] = until.Format(time.RFC3339Nano)
	}
	_ = json.NewEncoder(w).Encode(result)
}

// 통문이 활성 연결마다 판정을 반복 저장하지 않고 정책판 변경만 함께 확인한다.
func (s *server) gatewayVersion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if callerService(r) != "tongmun" {
		w.WriteHeader(403)
		return
	}
	if r.Method != "GET" || r.URL.Path != "/v1/version" || r.URL.RawQuery != "" || r.ContentLength != 0 {
		w.WriteHeader(400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	var v int64
	if err := s.db.QueryRowContext(ctx, "SELECT (body->>'version')::bigint FROM roleman_state WHERE singleton").Scan(&v); err != nil || v < 1 {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]int64{"version": v})
}

func (r request) deadline(x state, now time.Time, direct bool) time.Time {
	cap := now.UTC().Add(time.Minute)
	if direct {
		return cap
	}
	for _, d := range x.Delegations {
		if d.Active && d.Grantee == r.Actor && d.Grantor == r.Grantor && d.Resource == r.Resource && d.Action == r.Action && d.Session == r.Session {
			expires, e := time.Parse(time.RFC3339, d.ExpiresAt)
			if e != nil {
				return time.Time{}
			}
			if expires.Before(cap) {
				return expires.UTC()
			}
			return cap
		}
	}
	return time.Time{}
}
