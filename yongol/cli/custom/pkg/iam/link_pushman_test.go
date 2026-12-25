package iam

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func linkCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// 전용 시험 인증서로 실제 서버 TLS 설정을 거친다. 운영 인증서를 읽지 않는다.
func linkEndpoint(t *testing.T, s *server) (*httptest.Server, *http.Client) {
	t.Helper()
	dir := t.TempDir()
	var ca *x509.Certificate
	var signer ed25519.PrivateKey
	issue := func(name string, serial int64) ([]byte, []byte) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		linkCheck(t, err)
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
			DNSNames: []string{name},
		}
		switch name {
		case "ca":
			cert.IsCA = true
			cert.KeyUsage |= x509.KeyUsageCertSign
			ca, signer = cert, key
		case "roleman":
			cert.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		default:
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, pub, signer)
		linkCheck(t, err)
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		linkCheck(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	}
	write := func(name string, b []byte) string {
		file := filepath.Join(dir, name)
		linkCheck(t, os.WriteFile(file, b, 0600))
		return file
	}
	root, _ := issue("ca", 1)
	cert, key := issue("roleman", 2)
	cfg, err := internalTLS(write("server.crt", cert), write("server.key", key), write("ca.crt", root))
	linkCheck(t, err)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/authorize", s.authorize)
	endpoint := httptest.NewUnstartedServer(mux)
	endpoint.TLS = cfg
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	clientCert, err := tls.X509KeyPair(issue("pushman", 3))
	linkCheck(t, err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(root)
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{clientCert},
	}}}
	t.Cleanup(client.CloseIdleConnections)
	return endpoint, client
}

type linkReply struct {
	ID       string   `json:"request_id"`
	Decision string   `json:"decision"`
	Version  int      `json:"version"`
	Trace    []string `json:"trace"`
}

// 실제 PushMan에 아직 없는 호출 측 어댑터를 시험 안에서만 둔다.
// 요청에 맞는 명시적 허용이 있어야 서비스의 별도 업무 검사로 넘어간다.
func linkRequest(client *http.Client, url string, req map[string]any, execute func()) (linkReply, error) {
	var reply linkReply
	body, err := json.Marshal(req)
	if err != nil {
		return reply, err
	}
	res, err := client.Post(url+"/v1/authorize", "application/json", bytes.NewReader(body))
	if err != nil {
		return reply, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return reply, fmt.Errorf("인가 응답 %s", res.Status)
	}
	if err := json.NewDecoder(res.Body).Decode(&reply); err != nil {
		return reply, err
	}
	if reply.ID != req["request_id"] || reply.Version < 1 || len(reply.Trace) == 0 {
		return reply, fmt.Errorf("요청과 일치하지 않거나 근거가 없는 판정: %+v", reply)
	}
	if reply.Decision == "allow" {
		execute()
	}
	return reply, nil
}

func TestPushManDelegation(t *testing.T) {
	t.Setenv("ROLEMAN_BOOTSTRAP_TRMAN", "")
	dsn := os.Getenv("ROLEMAN_TEST_DB_URL")
	if dsn == "" {
		t.Skip("ROLEMAN_TEST_DB_URL 필요")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("시험 DB 주소 오류")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	schema := fmt.Sprintf("link_%d", time.Now().UnixNano())
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	_, err = db.ExecContext(ctx, "CREATE SCHEMA "+schema)
	linkCheck(t, err)
	defer db.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
	s := &server{db: db}
	const admin = "admin@example.test"
	const grantor = "owner@example.test"
	const repo = "team/app"
	linkCheck(t, s.initDB(ctx, []string{admin}))
	st, err := s.load(ctx)
	linkCheck(t, err)
	if !st.direct(st.person(admin), "route/roleman", "ReadState") || st.direct(st.person(admin), "route/front", "SaveState") || st.direct(st.person(admin), "route/trman", "Change") {
		t.Fatal("초기 관리 진입 범위가 일치하지 않음")
	}
	for i, p := range st.Policies {
		if p.Action == "FrontSlashPage" {
			st.Policies[i].Enabled = false
		}
	}
	st, err = s.update(ctx, admin, st)
	linkCheck(t, err)
	linkCheck(t, s.initDB(ctx, []string{"other@example.test"}))
	st, err = s.load(ctx)
	linkCheck(t, err)
	if st.direct(st.person(admin), "route/front", "FrontSlashPage") || st.admin("other@example.test") {
		t.Fatal("재시작이 관리 권한을 복원함")
	}
	st.Roles = append(st.Roles, role{ID: "publisher"})
	st.Subjects = append(st.Subjects, subject{ID: grantor, Kind: "human", Roles: []string{"admin", "publisher"}, Active: true}, subject{ID: "codex", Kind: "frontier", Active: true})
	st.Resources = append(st.Resources, resource{ID: repo, Service: "pushman", Active: true})
	st.Policies = append(st.Policies, policy{Role: "publisher", Resource: repo, Action: "export", Enabled: true})
	st, err = s.update(ctx, admin, st)
	linkCheck(t, err)
	if _, err = s.update(ctx, admin, state{Version: 1}); err != conflict {
		t.Fatalf("stale update: %v", err)
	}
	st.Subjects[0].Roles = append(st.Subjects[0].Roles, "publisher")
	if _, err = s.update(ctx, admin, st); err != forbidden {
		t.Fatalf("self grant: %v", err)
	}
	st.Subjects[0].Roles = []string{"admin"}
	st.Delegations = append(st.Delegations, delegation{ID: "docs", Grantor: grantor, Grantee: "codex", Resource: repo, Action: "export", Session: "desk", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), Paths: []string{"README.md"}, Active: true})
	if _, err = s.update(ctx, admin, st); err != forbidden {
		t.Fatalf("grant on behalf: %v", err)
	}
	st, err = s.update(ctx, grantor, st)
	linkCheck(t, err)
	endpoint, client := linkEndpoint(t, s)
	req := map[string]any{"actor": "codex", "session": "desk", "resource": repo, "action": "export", "paths": []string{"README.md"}, "conditions_ok": true}
	dispatch := func(id, want string, execute func()) {
		t.Helper()
		req["request_id"] = id
		reply, err := linkRequest(client, endpoint.URL, req, execute)
		linkCheck(t, err)
		if reply.Decision != want || reply.Version != st.Version {
			t.Fatalf("%s: %+v, want %s version %d", id, reply, want, st.Version)
		}
	}
	noExec := func() { t.Fatal("허용되지 않은 요청이 반출 단계에 도달") }
	req["request_id"] = "unrelated"
	req["resource"] = "route/front"
	if _, err = linkRequest(client, endpoint.URL, req, noExec); err == nil {
		t.Fatal("PushMan이 통문의 중계 자원에 접근함")
	}
	req["resource"] = repo
	calls := 0
	dispatch("docs-ok", "allow", func() { calls++ })
	if calls != 1 {
		t.Fatalf("업무 진입 횟수 %d", calls)
	}
	req["paths"] = []string{"README.md", "main.go"}
	dispatch("mixed", "deny", noExec)
	req["paths"] = []string{"README.md"}
	req["conditions_ok"] = false
	dispatch("internal", "deny", noExec)
	delete(req, "conditions_ok")
	dispatch("missing", "insufficient", noExec)
	req["conditions_ok"] = true
	t.Run("LocalExport", func(t *testing.T) {
		linkExport(t, func(id string, paths []string, fn func()) {
			req["paths"] = paths
			req["request_id"] = id
			reply, err := linkRequest(client, endpoint.URL, req, fn)
			linkCheck(t, err)
			if reply.Decision != "allow" {
				t.Fatalf("반출 권한 판정 %v", reply)
			}
		})
	})
	st.Delegations[0].Active = false
	st, err = s.update(ctx, admin, st)
	linkCheck(t, err)
	dispatch("revoked", "deny", noExec)
	recorded, err := s.load(ctx)
	linkCheck(t, err)
	if !slices.ContainsFunc(recorded.History, func(e event) bool {
		return e.RequestID == "revoked" && e.Decision == "deny" && e.Actor == "codex" &&
			e.Version == st.Version && e.Resource == repo && e.Action == "export" && len(e.Trace) > 0
	}) {
		t.Fatal("회수 후 거절한 요청의 판정 이력이 없음")
	}
	endpoint.Close()
	req["request_id"] = "offline"
	if _, err := linkRequest(client, endpoint.URL, req, noExec); err == nil {
		t.Fatal("연결 종료 후 정상 응답")
	}
}

// PATH에 시험용 용골 생성 pushman과 PostgreSQL 도구를 놓으면 로컬 bare
// 저장소 두 곳으로 실제 export 명령까지 확인한다. 외부 계정이나 원격은 쓰지 않는다.
func linkExport(t *testing.T, authorized func(string, []string, func())) {
	for _, bin := range []string{"pushman", "git", "initdb", "pg_ctl", "psql", "ssh-keygen"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("로컬 반출 시험에 %s 필요", bin)
		}
	}
	root := t.TempDir()
	if len(root) > 86 {
		t.Skip("시험용 PostgreSQL 소켓을 만들려면 짧은 TMPDIR 필요")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	repos, host := filepath.Join(root, "repos.list"), filepath.Join(root, "host")
	data, remote := filepath.Join(root, "data"), filepath.Join(root, "remote.git")
	bare := filepath.Join(data, "repos/team/app.git")
	environment := []string{"HOME=" + root, "PATH=" + os.Getenv("PATH"), "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=file",
		"PUSHMAN_DATA=" + data, "PUSHMAN_REPOS=" + repos, "PUSHMAN_LISTEN=127.0.0.1:0",
		"PUSHMAN_HOST_KEY=" + host, "PUSHMAN_AUTHORIZED_KEYS=" + host + ".pub",
		"PGHOST=" + root, "PGUSER=fixture", "PGDATABASE=postgres", "PGPORT=5432"}
	cmd := func(bin string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, bin, args...)
		c.Env, c.Dir = environment, root
		return c
	}
	run := func(bin string, args ...string) string {
		t.Helper()
		b, err := cmd(bin, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", bin, err, b)
		}
		return strings.TrimSpace(string(b))
	}
	run("initdb", "-D", "pg", "-U", "fixture", "--auth=trust", "--no-locale", "--encoding=UTF8", "--no-sync")
	run("pg_ctl", "-D", "pg", "-l", "pg.log", "-o", "-k "+root+" -c listen_addresses='' -c fsync=off", "-w", "start")
	defer func() {
		stopCtx, done := context.WithTimeout(context.Background(), 8*time.Second)
		defer done()
		c := exec.CommandContext(stopCtx, "pg_ctl", "-D", "pg", "-m", "fast", "-w", "stop")
		c.Env, c.Dir = environment, root
		if err := c.Run(); err != nil {
			t.Errorf("시험 DB 종료 오류 %v", err)
		}
	}()
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host)
	run("git", "init", "-q", "--bare", "-b", "main", remote)
	run("git", "init", "-q", "-b", "main", "work")
	write := func(name, content string) {
		linkCheck(t, os.WriteFile(filepath.Join(root, name), []byte(content), 0600))
	}
	write("repos.list", "team/app "+remote+"\n")
	write("work/README.md", "initial\n")
	write("work/LICENSE", "MIT\n")
	write("work/package.json", `{"version":"1.0.0"}`)
	commit := func() {
		run("git", "-C", "work", "add", ".")
		run("git", "-C", "work", "-c", "user.name=Fixture", "-c", "user.email=test@example.test", "commit", "-q", "-m", "test")
	}
	commit()
	run("git", "-C", "work", "push", "-q", remote, "main")
	write("work/README.md", "update\n")
	commit()
	run("git", "clone", "-q", "--bare", "work", bare)
	service := cmd("pushman", "serve")
	linkCheck(t, service.Start())
	defer func() { service.Process.Kill(); service.Wait() }()
	for n := 0; ; n++ {
		if run("psql", "-XAtc", "SELECT to_regclass('pushman.policies') IS NOT NULL") == "t" {
			break
		}
		if n > 100 {
			t.Fatal("PushMan 정책 초기화 대기 시간 초과")
		}
		time.Sleep(30 * time.Millisecond)
	}
	run("psql", "-XAtc", "INSERT INTO pushman.policies(repo,mode,version,remote,installation_id,repository_id,updated_by) VALUES ('team/app','manual',1,'',0,0,'fixture')")
	tip := func(dir string) string { return run("git", "-C", dir, "rev-parse", "main") }
	old := tip(remote)
	if old == tip(bare) {
		t.Fatal("반출할 커밋이 없음")
	}
	// 판정 이후에도 PushMan이 독립적으로 저장소의 현재 방침을 적용하는지 확인한다.
	changed := strings.Split(run("git", "-C", bare, "diff", "--name-only", old, tip(bare)), "\n")
	authorized("policy-changed", changed, func() {
		run("psql", "-XAtc", "UPDATE pushman.policies SET mode='internal',version=2 WHERE repo='team/app'")
		out, err := cmd("pushman", "export", "team/app", "main").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "내부 전용") {
			t.Fatalf("내부 전용 확인 오류 %v %s", err, out)
		}
	})
	if tip(remote) != old {
		t.Fatal("내부 전용 커밋이 원격에 반영됨")
	}
	run("psql", "-XAtc", "UPDATE pushman.policies SET mode='manual',version=3 WHERE repo='team/app'")
	authorized("policy-manual", changed, func() { run("pushman", "export", "team/app", "main") })
	if tip(remote) != tip(bare) {
		t.Fatal("허용한 커밋이 시험 원격에 반영되지 않음")
	}
}
