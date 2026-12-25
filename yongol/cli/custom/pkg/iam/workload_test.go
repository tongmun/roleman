package iam

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestWorkloadPolicy(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	q := workloadRequest{"demo", 2, []string{"z", "a"}, []string{"b"}}
	x := state{Version: 3, Subjects: []subject{{ID: "tomun/demo", Kind: "tomun", Active: true, Roles: []string{"reader"}}}}
	for _, topic := range []string{"z", "a", "b"} {
		action := "publish"
		if topic == "b" {
			action = "subscribe"
		}
		x.Resources = append(x.Resources, resource{ID: "topic/" + topic, Service: "msgman", Active: true})
		x.Policies = append(x.Policies, policy{Role: "reader", Resource: "topic/" + topic, Action: action, Enabled: true})
	}
	check := func(want string) {
		t.Helper()
		out, ev, err := q.evaluate(x, now)
		if err != nil || ev.Decision != want || len(ev.Trace) == 0 || out.Decision != want || out.Name != q.Name || out.Generation != 2 || out.Version != 3 {
			t.Fatalf("%+v %v want %s", out, err, want)
		}
		pub, sub, until := []string{}, []string{}, now
		if want == "allow" {
			pub, sub, until = q.Publish, q.Subscribe, now.Add(time.Minute)
		}
		if out.Publish == nil || out.Subscribe == nil || !slices.Equal(out.Publish, pub) || !slices.Equal(out.Subscribe, sub) || out.ValidUntil != until.Format(time.RFC3339) {
			t.Fatal(out)
		}
		raw, _ := json.Marshal(out)
		var fields map[string]any
		if json.Unmarshal(raw, &fields) != nil || len(fields) != 7 {
			t.Fatal(string(raw))
		}
	}
	check("allow")
	check("allow")
	x.Resources[2].Service = "pushman"
	check("deny")
	x.Resources[2].Service = "msgman"
	x.Policies[2].Enabled = false
	check("deny")
	x.Policies = x.Policies[:2]
	check("insufficient")
	q.Publish, q.Subscribe = []string{}, []string{}
	check("allow")
	x.Subjects[0].Active = false
	check("deny")
	x.Subjects[0].Active = true
	x.Subjects[0].Kind = "human"
	check("deny")
	x.Subjects = nil
	check("insufficient")
}

func TestWorkloadInput(t *testing.T) {
	for _, raw := range []string{
		`{"name":"demo","generation":2,"publish":[]}`,
		`{"name":"demo","generation":2,"publish":null,"subscribe":[]}`,
		`{"name":"demo","generation":0,"publish":[],"subscribe":[]}`,
	} {
		var q workloadRequest
		if json.Unmarshal([]byte(raw), &q) != nil || q.valid() {
			t.Fatal(raw)
		}
	}
	w := httptest.NewRecorder()
	new(server).workloadPolicy(w, httptest.NewRequest("POST", "/v1/workload-policy", nil))
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
