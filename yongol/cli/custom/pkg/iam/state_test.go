package iam

import (
	"testing"
	"time"
)

func TestLocalRegistryView(t *testing.T) {
	admin := subject{ID: localAdmin, Kind: "human", Active: true, Roles: []string{"admin"}}
	other := subject{ID: "other@example.org", Kind: "human", Active: true, Roles: []string{"admin"}}
	initial := func(bootstrap bool, users ...subject) state {
		x := state{Version: 1, Roles: []role{{ID: "admin"}}, Subjects: users}
		x.bootstrapGateway(bootstrap)
		if !x.valid() {
			t.Fatal("invalid initial state")
		}
		return x
	}
	x := initial(true, admin)
	for _, page := range localPages {
		r := request{RequestID: "test", Actor: localAdmin, Session: "remote", Resource: page.Resource, Action: page.Action}
		if r.valid() {
			t.Fatal("정책 별칭을 요청 행위로 승인", page)
		}
		next := x
		next.Subjects = []subject{admin, {ID: "frontier/test", Kind: "frontier", Active: true}}
		next.Delegations = []delegation{{ID: "test", Active: true, Grantor: localAdmin, Grantee: "frontier/test", Resource: page.Resource, Action: page.Action, Session: "test", Paths: []string{}, ExpiresAt: "2099-01-01T00:00:00Z"}}
		if !next.valid() || x.maintainsScope(localAdmin, next) {
			t.Fatal("정책 별칭 위임 검사", page)
		}
	}
	for _, id := range []string{"route/mdman", "route/pushman", "route/logman", "route/certman"} {
		if x.target(id).ID != "" {
			t.Fatal("선택 앱 초기 등록", id)
		}
	}
	for name, op := range map[string]string{"gateman": "ReadPage", "msgman": "StatusPage", "auditman": "AuditPage"} {
		res := "route/" + name
		r := request{Actor: localAdmin, Resource: res, Action: op, Session: "local/browser"}
		if !r.localRegistryView(x) || x.direct(admin, res, op) {
			t.Fatal("로컬 조회 범위", name)
		}
		for _, before := range []state{initial(false, admin), initial(true, other), initial(true, admin, other)} {
			if before.target(res).ID != "" {
				t.Fatal("일반 설치에 현황판 등록", name)
			}
		}
		r.Grantor = localAdmin
		if r.localRegistryView(x) {
			t.Fatal("위임 조회", name)
		}
		r.Grantor = ""
		r.Actor = other.ID
		extra := x
		extra.Subjects = []subject{admin, other}
		if r.localRegistryView(extra) {
			t.Fatal("다른 관리자에게 권한 확장", name)
		}
	}
	if x.direct(admin, "route/trman", "local/ReadStatus") {
		t.Fatal("bootstrap created local/ReadStatus")
	}
	// 과거 DB에 남은 정책은 로컬 웹 세션의 조회 근거가 되지 않는다.
	x.Policies = append(x.Policies, policy{Role: "admin", Resource: "route/trman", Action: "local/ReadStatus", Enabled: true})
	for _, tc := range []struct {
		actor, session, action string
		permitted              bool
	}{
		{localAdmin, "local/browser", "RegistryPage", true},
		{localAdmin, "local/browser", "ReadStatus", false},
		{localAdmin, "remote", "Catalog", true},
		{localAdmin, "remote", "RegistryPage", false},
		{localAdmin, "remote", "ReadStatus", false},
		{localAdmin, "local/", "RegistryPage", false},
		{localAdmin, "local/browser", "Change", false},
		{localAdmin, "local/browser", "CommandSet", false},
		{other.ID, "local/browser", "RegistryPage", false},
	} {
		ok := true
		r := request{Actor: tc.actor, Session: tc.session, Resource: "route/trman", Action: tc.action, ConditionsOK: &ok}
		x.Subjects = []subject{admin, other}
		got, _ := r.observations(x, time.Now())
		result, _, err := decide(got)
		if err != nil || (result == "allow") != tc.permitted {
			t.Errorf("%v: %s (%v)", tc, result, err)
		}
	}
	r := request{Actor: localAdmin, Session: "local/browser", Resource: "route/trman", Action: "RegistryPage"}
	for _, before := range []state{initial(false, admin), initial(true, other), initial(true, admin, other)} {
		before.Subjects = []subject{admin}
		if r.localRegistryView(before) {
			t.Fatal("non-local bootstrap gained local access")
		}
	}
	for _, action := range []string{"Catalog", "local/RegistryPage"} {
		before := initial(true, admin)
		for i, p := range before.Policies {
			if p.Action == action {
				before.Policies[i].Enabled = false
			}
		}
		if r.localRegistryView(before) {
			t.Fatal("revoked", action)
		}
	}
	if x.direct(admin, r.Resource, r.Action) {
		t.Fatal("local permission is delegable")
	}
	// 명시적으로 부여한 일반 ReadStatus 권한은 그대로 유효하다.
	x.Policies = append(x.Policies, policy{Role: "admin", Resource: "route/trman", Action: "ReadStatus", Enabled: true})
	ok := true
	r = request{Actor: localAdmin, Session: "remote", Resource: "route/trman", Action: "ReadStatus", ConditionsOK: &ok}
	got, _ := r.observations(x, time.Now())
	if result, _, err := decide(got); err != nil || result != "allow" {
		t.Fatalf("explicit ReadStatus: %s (%v)", result, err)
	}
}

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
