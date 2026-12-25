package iam

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"time"
)

type workloadRequest struct {
	Name       string   `json:"name"`
	Generation int64    `json:"generation"`
	Publish    []string `json:"publish"`
	Subscribe  []string `json:"subscribe"`
}

type workloadResponse struct {
	workloadRequest
	Decision   string `json:"decision"`
	Version    int64  `json:"version"`
	ValidUntil string `json:"valid_until"`
}

var workloadName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,48}[a-z0-9])?$`)

func (q workloadRequest) valid() bool {
	return workloadName.MatchString(q.Name) && q.Generation > 0 && q.Publish != nil && q.Subscribe != nil
}

// 발행과 구독은 같은 버전에서 판정한다. 토문 주체에는 위임을 합산하지 않는다.
func (q workloadRequest) evaluate(x state, now time.Time) (workloadResponse, event, error) {
	actor := "tomun/" + q.Name
	p := x.person(actor)
	ev := event{At: now, RequestID: fmt.Sprintf("trman/%s/%d/%d", q.Name, q.Generation, now.UnixNano()), Actor: actor, Resource: actor, Action: "workload-policy", Version: x.Version}
	out := workloadResponse{workloadRequest: q, Version: int64(x.Version)}
	// 주제가 없는 신청도 등록된 활성 토문인지 먼저 확인한다. 이 단계는 주제 권한을 주지 않는다.
	verdict, trace, err := decide(facts{Known: p.ID != "", Active: p.Active, ResourceActive: true, ConditionsOK: true, Direct: p.Kind == "tomun"})
	if err != nil {
		return workloadResponse{}, event{}, err
	}
	ev.Trace = trace
	for _, set := range []struct {
		action string
		topics []string
	}{{"publish", q.Publish}, {"subscribe", q.Subscribe}} {
		for _, topic := range set.topics {
			if verdict != "allow" {
				break
			}
			id := "topic/" + topic
			resource := x.target(id)
			defined := slices.ContainsFunc(x.Policies, func(r policy) bool { return r.Action == set.action && r.Resource == id })
			verdict, trace, err = decide(facts{Known: key(topic) && key(id) && resource.ID != "" && defined, Active: p.Active, ResourceActive: resource.Active, ConditionsOK: resource.Service == "msgman", Direct: x.direct(p, id, set.action)})
			if err != nil {
				return workloadResponse{}, event{}, err
			}
			if key(topic) && key(id) {
				ev.Trace = append(ev.Trace, set.action+" "+id)
			}
			ev.Trace = append(ev.Trace, trace...)
		}
	}
	ev.Decision = verdict
	out.Decision = verdict
	expires := now.UTC()
	if verdict == "allow" {
		expires = expires.Add(time.Minute)
	} else {
		out.Publish = []string{}
		out.Subscribe = []string{}
	}
	out.ValidUntil = expires.Format(time.RFC3339)
	return out, ev, nil
}

func (s *server) workloadPolicy(w http.ResponseWriter, r *http.Request) {
	if callerService(r) != "trman" {
		w.WriteHeader(403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.Path != "/v1/workload-policy" || r.URL.RawQuery != "" {
		w.WriteHeader(400)
		return
	}
	if mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type")); e != nil || mt != "application/json" {
		w.WriteHeader(415)
		return
	}
	var q workloadRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || !q.valid() {
		w.WriteHeader(400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	defer tx.Rollback()
	x, err := read(ctx, tx, false)
	if err != nil || x.Version <= 0 {
		w.WriteHeader(503)
		return
	}
	out, ev, err := q.evaluate(x, time.Now().UTC())
	if err == nil {
		var reviewed bool
		err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM roleman_reviews WHERE name=$1 AND generation=$2 AND version=$3 AND decision=$4)", q.Name, q.Generation, x.Version, out.Decision).Scan(&reviewed)
		if reviewed {
			ev.Trace = append(ev.Trace, "동일 세대·정책판 감사 재심사와 일치")
		}
	}
	if err == nil && out.Decision == "allow" {
		var ok bool
		ok, err = q.remember(ctx, tx)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		if !ok {
			w.WriteHeader(409)
			return
		}
	}
	if err != nil || ev.save(ctx, tx) != nil || tx.Commit() != nil {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
