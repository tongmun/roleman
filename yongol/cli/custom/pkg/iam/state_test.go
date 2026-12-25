package iam

import (
	"testing"
	"time"
)

func TestDelegationFactsStayTogether(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	const h = "user@example.test"
	x := state{
		Subjects:  []subject{{ID: h, Kind: "human", Active: true, Roles: []string{"admin", "writer"}}, {ID: "codex", Kind: "frontier", Active: true}},
		Roles:     []role{{ID: "admin"}, {ID: "writer"}},
		Resources: []resource{{ID: "team/project", Service: "pushman", Active: true}},
		Policies:  []policy{{Role: "writer", Resource: "team/project", Action: "push", Enabled: true}},
	}
	d := delegation{ID: "one", Grantor: h, Grantee: "codex", Resource: "team/project", Action: "push", Session: "session-a", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Paths: []string{"README.md"}, Active: true}
	other := d
	other.ID = "two"
	other.Paths = []string{"NOTICE"}
	x.Delegations = []delegation{d, other}
	if x.valid() {
		t.Fatal("같은 세션에 같은 행위의 활성 위임이 둘")
	}
	x.Delegations[1].Session = "session-b"
	if !x.valid() {
		t.Fatal("세션을 분리한 위임이 유효하지 않음")
	}
	yes := true
	req := request{Actor: "codex", Session: "session-a", Resource: "team/project", Action: "push", Paths: []string{"NOTICE"}, ConditionsOK: &yes}
	check := func(when time.Time, want string) {
		t.Helper()
		f, _ := req.observations(x, when)
		v, _, e := decide(f)
		if e != nil || v != want {
			t.Fatalf("%s != %s (%v)", v, want, e)
		}
	}
	check(now, "deny")
	req.Paths = nil
	check(now, "deny")
	req.Paths = []string{"README.md"}
	check(now, "allow")
	check(now.Add(time.Hour), "deny")
	x.Subjects[0].Active = false
	check(now, "deny")
	x.Subjects[0].Active = true
	x.Delegations[0].Paths = nil
	if x.valid() {
		t.Fatal("누락된 경로를 전체 허용으로 해석")
	}
	x.Delegations[0].Paths = []string{}
	if !x.valid() {
		t.Fatal("명시한 빈 경로 배열")
	}
	req.Paths = []string{"NOTICE"}
	check(now, "allow")
	req.Action = "unregistered"
	check(now, "insufficient")
}

func TestGatewayOwnership(t *testing.T) {
	owner := subject{ID: "one@example.org", Kind: "human", Roles: []string{"ops"}, Active: true}
	actor := subject{ID: "frontier/책상", Kind: "frontier", Active: true}
	now := time.Now().UTC()
	x := state{
		Subjects:    []subject{owner, actor},
		Resources:   []resource{{ID: "route/tongmun", Service: "tongmun", Active: true}},
		Policies:    []policy{{Role: "ops", Resource: "route/tongmun", Action: "connectFrontier", Enabled: true}},
		Delegations: []delegation{{ID: "first", Grantor: owner.ID, Grantee: actor.ID, Session: "approval/책상/823", Resource: "route/tongmun", Action: "connectFrontier", Paths: []string{}, Active: true, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}},
	}
	yes := true
	r := request{RequestID: "req", Actor: actor.ID, Session: "approval/책상/823", Resource: "route/tongmun", Action: "connectFrontier", ConditionsOK: &yes}
	for _, c := range []struct{ owner, session, want string }{
		{owner.ID, "approval/책상/823", "allow"},
		{owner.ID, "approval/책상/824", "deny"},
		{"two@example.org", "approval/책상/823", "deny"},
		{"", "approval/책상/823", "deny"},
	} {
		r.Grantor = c.owner
		r.Session = c.session
		if !r.valid() {
			t.Fatal("요청 형식 오류")
		}
		f, _ := r.observations(x, now)
		got, _, err := decide(f)
		if err != nil || got != c.want {
			t.Errorf("got %s, want %s", got, c.want)
		}
	}
}

func TestGatewayDeadline(t *testing.T) {
	now := time.Now().UTC()
	until := now.Add(15 * time.Second)
	r := request{Actor: "frontier/office", Grantor: "owner@example.org", Resource: "route/tongmun", Action: "connectFrontier", Session: "approval/office/4"}
	x := state{Delegations: []delegation{{Grantee: r.Actor, Grantor: r.Grantor, Resource: r.Resource, Action: r.Action, Session: r.Session, Active: true, ExpiresAt: until.Format(time.RFC3339Nano)}}}
	if !r.deadline(x, now, false).Equal(until) || !r.deadline(x, now, true).Equal(now.Add(time.Minute)) {
		t.Fatal("위임·직접권한 기한 오류")
	}
	r.Session = "approval/office/5"
	if !r.deadline(x, now, false).IsZero() {
		t.Fatal("다른 세션의 기한 사용")
	}
}
