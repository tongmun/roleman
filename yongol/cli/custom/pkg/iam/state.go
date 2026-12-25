package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/mail"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

type server struct {
	db           *sql.DB
	registration *webRegistration
}
type subject struct {
	ID     string   `json:"id"`
	Kind   string   `json:"kind"`
	Active bool     `json:"active"`
	Roles  []string `json:"roles"`
}
type role struct {
	ID string `json:"id"`
}
type resource struct {
	ID      string `json:"id"`
	Service string `json:"service"`
	Active  bool   `json:"active"`
}
type policy struct {
	Role     string `json:"role"`
	Resource string `json:"resource"`
	Action   string `json:"action"`
	Enabled  bool   `json:"enabled"`
}
type delegation struct {
	ID        string   `json:"id"`
	Grantor   string   `json:"grantor"`
	Grantee   string   `json:"grantee"`
	Resource  string   `json:"resource"`
	Action    string   `json:"action"`
	Session   string   `json:"session"`
	ExpiresAt string   `json:"expires_at"`
	Paths     []string `json:"paths"`
	Active    bool     `json:"active"`
}
type event struct {
	At        time.Time `json:"at"`
	RequestID string    `json:"request_id"`
	Actor     string    `json:"actor"`
	Resource  string    `json:"resource"`
	Action    string    `json:"action"`
	Version   int       `json:"version"`
	Decision  string    `json:"decision"`
	Trace     []string  `json:"trace"`
}
type state struct {
	Version     int          `json:"version"`
	Subjects    []subject    `json:"subjects"`
	Roles       []role       `json:"roles"`
	Resources   []resource   `json:"resources"`
	Policies    []policy     `json:"policies"`
	Delegations []delegation `json:"delegations"`
	History     []event      `json:"history"`
}

var (
	forbidden = errors.New("허용되지 않은 변경")
	invalid   = errors.New("권한 자료가 올바르지 않습니다")
	conflict  = errors.New("이전 버전입니다")
	idRE      = regexp.MustCompile("^[A-Za-z0-9가-힣][A-Za-z0-9가-힣.@_:+/-]{0,191}$")
)

func key(v string) bool { return idRE.MatchString(v) }
func human(v string) bool {
	m, e := mail.ParseAddress(v)
	return e == nil && m.Address == v && strings.ToLower(v) == v && key(v)
}
func validPath(v string) bool {
	return strings.TrimSpace(v) != "" && path.Clean(v) == v && !path.IsAbs(v) && v != "." && v != ".." && !strings.HasPrefix(v, "../") && !strings.Contains(v, "\\") && strings.IndexFunc(v, unicode.IsControl) < 0
}
func (x state) person(id string) subject {
	for _, p := range x.Subjects {
		if p.ID == id {
			return p
		}
	}
	return subject{}
}
func (x state) target(id string) resource {
	for _, r := range x.Resources {
		if r.ID == id {
			return r
		}
	}
	return resource{}
}
func (x state) admin(id string) bool {
	a := x.person(id)
	return a.Active && a.Kind == "human" && slices.Contains(a.Roles, "admin")
}
func (x state) direct(p subject, res, action string) bool {
	if p.Kind == "frontier" || !p.Active {
		return false
	}
	for _, q := range x.Policies {
		if q.Enabled && q.Resource == res && q.Action == action && slices.Contains(p.Roles, q.Role) {
			return true
		}
	}
	return false
}
func (x state) valid() bool {
	roles := map[string]bool{}
	subjects := map[string]subject{}
	resources := map[string]bool{}
	delegations := map[string]bool{}
	grants := map[[4]string]bool{}
	policies := map[[3]string]bool{}
	for _, r := range x.Roles {
		if !key(r.ID) || roles[r.ID] {
			return false
		}
		roles[r.ID] = true
	}
	hasAdmin := false
	for _, p := range x.Subjects {
		if !key(p.ID) || subjects[p.ID].ID != "" {
			return false
		}
		if strings.HasPrefix(p.ID, "frontier/") && p.Kind != "frontier" || strings.HasPrefix(p.ID, "tomun/") && p.Kind != "tomun" {
			return false
		}
		switch p.Kind {
		case "human":
			if !human(p.ID) {
				return false
			}
		case "tomun":
		case "frontier":
			if len(p.Roles) > 0 {
				return false
			}
		default:
			return false
		}
		seen := map[string]bool{}
		for _, r := range p.Roles {
			if !roles[r] || seen[r] || r == "admin" && p.Kind != "human" {
				return false
			}
			seen[r] = true
		}
		hasAdmin = hasAdmin || p.Active && seen["admin"]
		subjects[p.ID] = p
	}
	if !hasAdmin {
		return false
	}
	for _, r := range x.Resources {
		if !key(r.ID) || resources[r.ID] || !key(r.Service) {
			return false
		}
		if (r.Service == "tongmun") != strings.HasPrefix(r.ID, "route/") || r.Service == "tongmun" && !gatewayRoute(r.ID) {
			return false
		}
		if strings.HasPrefix(r.ID, "task/") && (r.Service != "trman" || taskOwner(r.ID) == "") {
			return false
		}
		if strings.HasPrefix(r.ID, "topic/") && (r.Service != "msgman" || len(r.ID) == len("topic/")) {
			return false
		}
		resources[r.ID] = true
	}
	for _, q := range x.Policies {
		k := [3]string{q.Role, q.Resource, q.Action}
		if !roles[q.Role] || !resources[q.Resource] || !key(q.Action) || policies[k] {
			return false
		}
		policies[k] = true
	}
	for _, d := range x.Delegations {
		if d.Paths == nil {
			return false
		}
		if !key(d.ID) || delegations[d.ID] || !key(d.Session) || !key(d.Action) || !resources[d.Resource] || subjects[d.Grantor].Kind != "human" || subjects[d.Grantee].Kind != "frontier" {
			return false
		}
		if _, err := time.Parse(time.RFC3339, d.ExpiresAt); err != nil {
			return false
		}
		for _, p := range d.Paths {
			if !validPath(p) {
				return false
			}
		}
		k := [4]string{d.Grantee, d.Resource, d.Action, d.Session}
		if d.Active && grants[k] {
			return false
		}
		if d.Active {
			grants[k] = true
		}
		delegations[d.ID] = true
	}
	return true
}

// 관리자 본인의 역할은 다른 관리자가 변경한다. 위임은 권한을 보유한 당사자만 추가한다.
func (x state) maintainsScope(actor string, next state) bool {
	old, now := x.person(actor), next.person(actor)
	if !now.Active || len(now.Roles) != len(old.Roles) {
		return false
	}
	for _, r := range now.Roles {
		if !slices.Contains(old.Roles, r) {
			return false
		}
	}
	for _, p := range next.Subjects {
		if before := x.person(p.ID); before.ID != "" && before.Kind != p.Kind {
			return false
		}
	}
	for _, r := range next.Resources {
		if before := x.target(r.ID); before.ID != "" && before.Service != r.Service {
			return false
		}
	}
	prior := map[string]delegation{}
	for _, d := range x.Delegations {
		prior[d.ID] = d
	}
	for _, d := range next.Delegations {
		if !d.Active || reflect.DeepEqual(prior[d.ID], d) {
			continue
		}
		if localPageAlias(d.Resource, d.Action) || d.Grantor != actor || !x.direct(old, d.Resource, d.Action) || !next.direct(now, d.Resource, d.Action) || !next.target(d.Resource).Active {
			return false
		}
	}
	for _, q := range next.Policies {
		if !q.Enabled || !slices.Contains(now.Roles, q.Role) {
			continue
		}
		before, after := x.target(q.Resource), next.target(q.Resource)
		if !x.direct(old, q.Resource, q.Action) || before.Service != after.Service || !before.Active && after.Active {
			return false
		}
	}
	return true
}

const schema = `
CREATE TABLE IF NOT EXISTS roleman_state (singleton boolean PRIMARY KEY CHECK(singleton), body jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS roleman_versions (version bigint PRIMARY KEY, actor text NOT NULL, changed_at timestamptz NOT NULL DEFAULT now(), body jsonb NOT NULL);
 CREATE TABLE IF NOT EXISTS roleman_workloads(name text PRIMARY KEY, generation bigint NOT NULL, body jsonb NOT NULL, since timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE IF NOT EXISTS roleman_reviews(message text PRIMARY KEY, incident text NOT NULL, name text NOT NULL, generation bigint NOT NULL, version bigint NOT NULL, decision text NOT NULL);
CREATE INDEX IF NOT EXISTS roleman_review_lookup ON roleman_reviews(name,generation,version,decision);
CREATE TABLE IF NOT EXISTS roleman_events (id bigserial PRIMARY KEY, body jsonb NOT NULL);`

func (s *server) initDB(ctx context.Context, admins []string) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(815235190)"); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, schema); e != nil {
		return e
	}
	var exists bool
	if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM roleman_state)").Scan(&exists); e != nil {
		return e
	}
	if !exists {
		initial := state{Version: 1, Roles: []role{{ID: "admin"}}, Resources: []resource{}, Policies: []policy{}, Delegations: []delegation{}}
		bootstrap := os.Getenv("ROLEMAN_BOOTSTRAP_TRMAN")
		if bootstrap != "" && bootstrap != "true" && bootstrap != "false" {
			return invalid
		}
		for _, id := range admins {
			initial.Subjects = append(initial.Subjects, subject{ID: strings.TrimSpace(id), Kind: "human", Active: true, Roles: []string{"admin"}})
		}
		initial.bootstrapGateway(bootstrap == "true")
		if !initial.valid() {
			return invalid
		}
		if e = persist(ctx, tx, "bootstrap", initial); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func persist(ctx context.Context, tx *sql.Tx, actor string, x state) error {
	x.History = nil
	b, e := json.Marshal(x)
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO roleman_versions(version,actor,body) VALUES($1,$2,$3)`, x.Version, actor, b); e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO roleman_state(singleton,body) VALUES(true,$1) ON CONFLICT(singleton) DO UPDATE SET body=excluded.body`, b)
	return e
}
func read(ctx context.Context, tx *sql.Tx, write bool) (state, error) {
	query := "SELECT body FROM roleman_state WHERE singleton FOR SHARE"
	if write {
		query = "SELECT body FROM roleman_state WHERE singleton FOR UPDATE"
	}
	var b []byte
	var x state
	if e := tx.QueryRowContext(ctx, query).Scan(&b); e != nil {
		return state{}, e
	}
	e := json.Unmarshal(b, &x)
	return x, e
}
func (s *server) load(ctx context.Context) (state, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return state{}, e
	}
	defer tx.Rollback()
	x, e := read(ctx, tx, false)
	if e != nil {
		return state{}, e
	}
	rows, e := tx.QueryContext(ctx, "SELECT body FROM roleman_events ORDER BY id DESC LIMIT 100")
	if e != nil {
		return state{}, e
	}
	defer rows.Close()
	x.History = []event{}
	for rows.Next() {
		var b []byte
		var entry event
		if e = rows.Scan(&b); e != nil {
			return state{}, e
		}
		if e = json.Unmarshal(b, &entry); e != nil {
			return state{}, e
		}
		x.History = append(x.History, entry)
	}
	if e = rows.Err(); e != nil {
		return state{}, e
	}
	return x, tx.Commit()
}
func (s *server) update(ctx context.Context, actor string, next state) (state, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return state{}, e
	}
	defer tx.Rollback()
	x, e := read(ctx, tx, true)
	if e != nil {
		return state{}, e
	}
	if !x.admin(actor) {
		return state{}, forbidden
	}
	if x.Version != next.Version {
		return state{}, conflict
	}
	for i, p := range next.Subjects {
		if p.Roles == nil {
			next.Subjects[i].Roles = []string{}
		}
	}
	if !next.valid() {
		return state{}, invalid
	}
	allowed, trace, e := decide(facts{Known: true, Active: true, ResourceActive: true, Direct: x.admin(actor), ConditionsOK: x.maintainsScope(actor, next)})
	if e != nil {
		return state{}, e
	}
	record := event{At: time.Now().UTC(), RequestID: "policy-" + time.Now().UTC().Format("20060102T150405.000000000"), Actor: actor, Resource: "roleman", Action: "policy.update", Version: x.Version, Decision: allowed, Trace: trace}
	if e = record.save(ctx, tx); e != nil {
		return state{}, e
	}
	if allowed != "allow" {
		if e = tx.Commit(); e != nil {
			return state{}, e
		}
		return state{}, forbidden
	}
	next.Version++
	if e = persist(ctx, tx, actor, next); e != nil {
		return state{}, e
	}
	if e = tx.Commit(); e != nil {
		return state{}, e
	}
	next.History = nil
	return next, nil
}
func (entry event) save(ctx context.Context, tx *sql.Tx) error {
	b, e := json.Marshal(entry)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO roleman_events(body) VALUES($1)", b)
	return e
}
