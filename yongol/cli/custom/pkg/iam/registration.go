package iam

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"
)

type webRegistration struct {
	db                                 *sql.DB
	name, version, image, policy, spec string
	port                               int
	ops                                []string
}

type binding struct {
	Generation                                           int64
	Name, Token, Version, Digest, Service, Path, APIPath string
	Web                                                  struct {
		OpenAPI string `json:"openapi_sha256"`
		Policy  string `json:"policy_sha256"`
		Port    int    `json:"port"`
	}
}

func loadRegistration() (*webRegistration, error) {
	dir, url := os.Getenv("ROLEMAN_WEB_CONTRACT_DIR"), os.Getenv("ROLEMAN_WEB_DATABASE_URL")
	if dir == "" && url == "" {
		return nil, nil
	}
	if !filepath.IsAbs(dir) || url == "" {
		return nil, invalid
	}
	var contract struct {
		Name, Version, Digest string
		Port                  int
	}
	var authz struct {
		Schema, Service string
		Operations      []struct {
			ID           string `json:"operation_id"`
			Method, Path string
		}
	}
	b, e := os.ReadFile(filepath.Join(dir, "release.json"))
	if e != nil || json.Unmarshal(b, &contract) != nil || contract.Name != "certman" || contract.Version == "" || contract.Port < 1 || contract.Port > 65535 || len(contract.Digest) != 71 || contract.Digest[:7] != "sha256:" || !digestRE.MatchString(contract.Digest[7:]) {
		return nil, invalid
	}
	spec, e := os.ReadFile(filepath.Join(dir, "openapi.yaml"))
	if e != nil || len(spec) == 0 {
		return nil, invalid
	}
	policy, e := os.ReadFile(filepath.Join(dir, "authz.json"))
	if e != nil || json.Unmarshal(policy, &authz) != nil || authz.Schema != "yongol-authz/v1" || authz.Service != contract.Name {
		return nil, invalid
	}
	r := &webRegistration{name: contract.Name, version: contract.Version, image: contract.Digest, port: contract.Port, policy: fmt.Sprintf("sha256:%x", sha256.Sum256(policy)), spec: fmt.Sprintf("sha256:%x", sha256.Sum256(spec))}
	allowed := map[string]string{"ReadPage": "/certman/", "CommandSet": "/api/certman/commands", "ReadStatus": "/api/certman/commands/status"}
	for _, op := range authz.Operations {
		if op.Method != "GET" || op.Path == "" || allowed[op.ID] != op.Path {
			return nil, invalid
		}
		r.ops = append(r.ops, op.ID)
		delete(allowed, op.ID)
	}
	if len(allowed) > 0 {
		return nil, invalid
	}
	r.db, e = sql.Open("pgx", url)
	if e != nil {
		return nil, e
	}
	r.db.SetMaxOpenConns(2)
	return r, nil
}

func (r *webRegistration) close() error {
	if r == nil {
		return nil
	}
	return r.db.Close()
}

func (r *webRegistration) desired(ctx context.Context) (binding, error) {
	var b binding
	var raw []byte
	err := r.db.QueryRowContext(ctx, `SELECT name,generation,token::text,version,digest,web,path,api_path,service
 FROM trman.web_desired WHERE name=$1 AND expires_at>clock_timestamp() AND expires_at<=clock_timestamp()+interval '60 seconds'`, r.name).Scan(&b.Name, &b.Generation, &b.Token, &b.Version, &b.Digest, &raw, &b.Path, &b.APIPath, &b.Service)
	if err != nil {
		return b, err
	}
	return b, json.Unmarshal(raw, &b.Web)
}

func (r *webRegistration) matches(b binding) bool {
	return b.Generation > 0 && b.Token != "" && b.Name == r.name && b.Version == r.version && b.Digest == r.image && b.Web.Port == r.port && b.Web.Policy == r.policy && b.Web.OpenAPI == r.spec && b.Path == "/"+r.name+"/" && b.APIPath == "/api/"+r.name+"/" && b.Service == r.name+"."+r.name+".svc"
}

func (r *webRegistration) active(ctx context.Context) bool {
	b, e := r.desired(ctx)
	return e == nil && r.matches(b)
}

// 동일한 한 관리자가 승인된 경로 전부에 접근할 수 있는지 실제 인가 사안으로 확인한다.
func (r *webRegistration) approved(x state) bool {
	for _, a := range x.Subjects {
		if !x.admin(a.ID) {
			continue
		}
		ok := len(r.ops) > 0
		for _, op := range r.ops {
			yes := true
			req := request{Actor: a.ID, Resource: "route/" + r.name, Action: op, ConditionsOK: &yes}
			f, _ := req.observations(x, time.Now())
			result, _, e := decide(f)
			if e != nil || result != "allow" {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (s *server) observeRoute(ctx context.Context) error {
	r := s.registration
	b, e := r.desired(ctx)
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	x, e := read(ctx, tx, false)
	if e != nil {
		return e
	}
	confirmed := r.matches(b) && r.approved(x)
	_, e = r.db.ExecContext(ctx, `INSERT INTO trman.web_receipts(name,token,confirmed)
 SELECT name,token,$3 FROM trman.web_desired WHERE name=$1 AND token=$2 AND generation=$4 AND expires_at>clock_timestamp()
 ON CONFLICT(name,observer) DO UPDATE SET token=excluded.token,confirmed=excluded.confirmed`, b.Name, b.Token, confirmed, b.Generation)
	if e != nil {
		return e
	}
	return tx.Commit()
}

func (s *server) watchRegistration(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		check, cancel := context.WithTimeout(ctx, 4*time.Second)
		e := s.observeRoute(check)
		cancel()
		if e != nil && ctx.Err() == nil {
			log.Print("RoleMan 웹 등록 확인 보류")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
