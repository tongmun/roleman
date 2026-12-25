package iam

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/tongmun/tongmun/go/pkg/tongmun"
)

func TestLocalRegistryBootstrapDB(t *testing.T) {
	dsn := os.Getenv("ROLEMAN_TEST_DB_URL")
	if dsn == "" {
		t.Skip("ROLEMAN_TEST_DB_URL 필요")
	}
	t.Setenv("ROLEMAN_BOOTSTRAP_TRMAN", "true")
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("시험 DB 주소 오류")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	schema := fmt.Sprintf("registry_%d", time.Now().UnixNano())
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	_, err = db.ExecContext(ctx, "CREATE SCHEMA "+schema)
	linkCheck(t, err)
	defer db.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
	s := &server{db: db}
	start := func() { linkCheck(t, s.initDB(ctx, []string{localAdmin})) }
	check := func(route, session, action string, want bool) {
		t.Helper()
		ok := true
		body, err := json.Marshal(request{RequestID: "test", Actor: localAdmin, Session: session, Resource: route, Action: action, ConditionsOK: &ok})
		linkCheck(t, err)
		r := httptest.NewRequest("POST", "/v1/authorize", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "tongmun"}, DNSNames: []string{"tongmun"}}}}}
		w := httptest.NewRecorder()
		s.authorize(w, r)
		var result struct{ Decision string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Decision == "" || (result.Decision == "allow") != want {
			t.Fatalf("%q %q %q: %v %s", route, session, action, w.Code, result.Decision)
		}
	}
	start()
	pages := map[string]string{"route/trman": "RegistryPage", "route/gateman": "ReadPage", "route/msgman": "StatusPage", "route/auditman": "AuditPage"}
	for route, page := range pages {
		check(route, "local/test", page, true)
		check(route, "remote", page, false)
		check(route, "local/test", "ReadStatus", false)
		check(route, "local/test", "Change", false)
	}
	check("route/trman", "remote", "ReadStatus", false)
	x, err := s.load(ctx)
	linkCheck(t, err)
	for i, p := range x.Policies {
		if p.Action == "local/"+pages[p.Resource] {
			x.Policies[i].Enabled = false
		}
	}
	_, err = s.update(ctx, localAdmin, x)
	linkCheck(t, err)
	start()
	for route, page := range pages {
		check(route, "local/test", page, false)
	}
	x, err = s.load(ctx)
	linkCheck(t, err)
	for i, p := range x.Policies {
		if p.Action != "local/"+pages[p.Resource] {
			continue
		}
		x.Policies[i].Enabled = true
		if _, err = s.update(ctx, localAdmin, x); err != forbidden {
			t.Fatalf("자가 복원 거절 실패 %s: %v", p.Resource, err)
		}
		x.Policies[i].Enabled = false
	}
	// 세 현황판이 등록된 적 없는 이전 정책판도 재기동만으로 확장하지 않는다.
	legacy := func(id string) bool { return id != "route/trman" && pages[id] != "" }
	x.Policies = slices.DeleteFunc(x.Policies, func(p policy) bool { return legacy(p.Resource) })
	x.Resources = slices.DeleteFunc(x.Resources, func(r resource) bool { return legacy(r.ID) })
	_, err = s.update(ctx, localAdmin, x)
	linkCheck(t, err)
	start()
	x, err = s.load(ctx)
	linkCheck(t, err)
	for id := range pages {
		if legacy(id) && x.target(id).ID != "" {
			t.Fatal("기존 설치의 자원 자동 생성", id)
		}
	}
}

func TestApprovalReview(t *testing.T) {
	t.Setenv("ROLEMAN_BOOTSTRAP_TRMAN", "true")
	dsn := os.Getenv("ROLEMAN_TEST_DB_URL")
	if dsn == "" {
		t.Skip("ROLEMAN_TEST_DB_URL 필요")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("시험 DB 주소 오류")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	schema := fmt.Sprintf("review_%d", time.Now().UnixNano())
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	_, err = db.ExecContext(ctx, "CREATE SCHEMA "+schema)
	linkCheck(t, err)
	defer db.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
	s := &server{db: db}
	linkCheck(t, s.initDB(ctx, []string{"admin@example.org"}))
	x, err := s.load(ctx)
	version := func(caller string, code int) {
		r := httptest.NewRequest("GET", "/v1/version", nil)
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: caller}, DNSNames: []string{caller}}}}}
		w := httptest.NewRecorder()
		s.gatewayVersion(w, r)
		if w.Code != code || code == 200 && w.Body.String() != "{\"version\":1}\n" {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	version("tongmun", 200)
	version("trman", 403)
	linkCheck(t, err)
	admin := "admin@example.org"
	if !x.direct(x.person(admin), "route/trman", "Catalog") || x.direct(x.person(admin), "route/trman", "Change") {
		t.Fatal("catalog scope")
	}
	elevated := x
	elevated.Policies = append(elevated.Policies, policy{Role: "admin", Resource: "route/trman", Action: "Change", Enabled: true})
	if _, err = s.update(ctx, admin, elevated); err != forbidden {
		t.Fatal("self grant", err)
	}
	for i, p := range x.Policies {
		if p.Resource == "route/trman" {
			x.Policies[i].Enabled = false
		}
	}
	_, err = s.update(ctx, admin, x)
	linkCheck(t, err)
	linkCheck(t, s.initDB(ctx, []string{admin}))
	x, err = s.load(ctx)
	if x.direct(x.person(admin), "route/trman", "Catalog") {
		t.Fatal("revoked grant restored")
	}
	linkCheck(t, err)
	id := "task/demo/summarize/" + strings.Repeat("a", 64)
	x.Roles = append(x.Roles, role{ID: "worker"})
	x.Subjects = append(x.Subjects, subject{ID: "tomun/demo", Kind: "tomun", Active: true, Roles: []string{"worker"}})
	for key, action := range map[string]string{id: "create", "topic/demo.done": "publish"} {
		svc := "msgman"
		if key == id {
			svc = "trman"
		}
		x.Resources = append(x.Resources, resource{ID: key, Service: svc, Active: true})
		x.Policies = append(x.Policies, policy{Role: "worker", Resource: key, Action: action, Enabled: true})
	}
	save := func() {
		x.Version++
		if !x.valid() {
			t.Fatal("invalid")
		}
		tx, e := db.BeginTx(ctx, nil)
		linkCheck(t, e)
		defer tx.Rollback()
		linkCheck(t, persist(ctx, tx, "admin@example.org", x))
		linkCheck(t, tx.Commit())
	}
	save()
	post := func(path string, data any, code int, want string) {
		raw, _ := json.Marshal(data)
		r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "trman"}, DNSNames: []string{"trman"}}}}}
		w := httptest.NewRecorder()
		if path == "/v1/authorize" {
			s.authorize(w, r)
		} else {
			s.workloadPolicy(w, r)
		}
		var reply struct{ Decision string }
		if w.Code != code || code == 200 && (json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Decision != want) {
			t.Fatalf("got %d %s want %d %s", w.Code, reply.Decision, code, want)
		}
	}
	q := workloadRequest{"demo", 2, []string{"demo.done"}, []string{}}
	const route = "/v1/workload-policy"
	post(route, q, 200, "allow")
	msg := tongmun.Message{ID: "audit-1", Subject: "demo", Kind: "report", Topic: auditTopic, Publisher: "auditman", OccurredAt: time.Now(), Payload: json.RawMessage(`{"incident":"case1","synthetic":false,"service":"demo","kind":"unexplained","status":"open"}`)}
	linkCheck(t, s.reviewIncident(ctx, msg))
	linkCheck(t, s.reviewIncident(ctx, msg))
	post(route, q, 200, "allow")
	ok := true
	r := request{RequestID: "a1", Actor: "tomun/demo", Resource: id, Action: "create", Session: "generation/2", ConditionsOK: &ok, Paths: []string{}}
	post("/v1/authorize", r, 200, "allow")
	q.Generation = 4
	post(route, q, 200, "allow")
	post("/v1/authorize", r, 200, "deny")
	q.Generation = 2
	post(route, q, 409, "")
	msg.ID = "stale"
	linkCheck(t, s.reviewIncident(ctx, msg))
	msg.OccurredAt = time.Now()
	msg.Publisher = "demo"
	msg.ID = "foreign"
	linkCheck(t, s.reviewIncident(ctx, msg))
	for i, p := range x.Policies {
		if p.Resource == "topic/demo.done" {
			x.Policies[i].Enabled = false
		}
	}
	save()
	msg.Publisher = "auditman"
	msg.ID = "audit-2"
	linkCheck(t, s.reviewIncident(ctx, msg))
	q.Generation = 4
	post(route, q, 200, "deny")
	var found string
	linkCheck(t, db.QueryRowContext(ctx, "SELECT string_agg(decision,',' ORDER BY generation) FROM roleman_reviews").Scan(&found))
	if found != "allow,deny" {
		t.Fatal(found)
	}
}
