package iam

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	_ "github.com/jackc/pgx/v5/stdlib"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	service "github.com/tangine/tangstd/go/pkg/errors"
)

// 통문은 외부 입력의 로컬 표시를 버리고 루프백 전용 리스너에서만 이 헤더를 채운다.
func sameWebOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 {
		return false
	}
	local := r.Header.Values("X-Tongmun-Local-Origin")
	if len(local) == 0 {
		return strings.EqualFold(origins[0], "https://"+r.Host)
	}
	port, ok := strings.CutPrefix(r.Host, "localhost:")
	n, err := strconv.ParseUint(port, 10, 16)
	return ok && err == nil && n >= 1024 && port == strconv.FormatUint(n, 10) &&
		len(local) == 1 && local[0] == "http://"+r.Host && origins[0] == local[0]
}

type runtime struct {
	srv  *server
	http *http.Server
	stop context.CancelFunc
}

var current atomic.Pointer[runtime]

func internalTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	key, e := tls.LoadX509KeyPair(certFile, keyFile)
	if e != nil {
		return nil, e
	}
	ca, e := os.ReadFile(caFile)
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("클라이언트 CA를 읽을 수 없습니다")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{key}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, nil
}
func Open(c tm.Context, _ tm.Backing) error {
	if err := checkSubscriber(); err != nil {
		return err
	}
	cfg, e := internalTLS(os.Getenv("ROLEMAN_TLS_CERT_FILE"), os.Getenv("ROLEMAN_TLS_KEY_FILE"), os.Getenv("ROLEMAN_CLIENT_CA_FILE"))
	if e != nil {
		return errors.New("mTLS 설정을 확인하세요")
	}
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return errors.New("DATABASE_URL이 필요합니다")
	}
	db, e := sql.Open("pgx", url)
	if e != nil {
		return errors.New("DB 연결 설정 오류")
	}
	db.SetMaxOpenConns(8)
	s := &server{db: db}
	ctx, cancel := context.WithTimeout(tm.GoContext(c), 10*time.Second)
	defer cancel()
	if e = s.initDB(ctx, strings.Split(os.Getenv("ROLEMAN_ADMIN_EMAILS"), ",")); e != nil {
		db.Close()
		return errors.New("DB 또는 최초 관리자 설정 오류")
	}
	if s.registration, e = loadRegistration(); e != nil {
		db.Close()
		return errors.New("웹 등록 설정 오류")
	}
	listener, e := net.Listen("tcp", ":8443")
	if e != nil {
		s.registration.close()
		db.Close()
		return e
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/authorize", s.authorize)
	mux.HandleFunc("GET /v1/version", s.gatewayVersion)
	mux.HandleFunc("POST /v1/workload-policy", s.workloadPolicy)
	h := &http.Server{Handler: mux, TLSConfig: cfg, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16384}
	subctx, stop := context.WithCancel(context.Background())
	current.Store(&runtime{s, h, stop})
	go s.subscribe(subctx)
	if s.registration != nil {
		go s.watchRegistration(subctx)
	}
	go func() {
		if err := h.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			syscall.Kill(os.Getpid(), syscall.SIGTERM)
		}
	}()
	return nil
}
func Close(_ tm.Context, _ tm.Backing) error {
	rt := current.Swap(nil)
	if rt == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rt.stop()
	return errors.Join(rt.http.Shutdown(ctx), rt.srv.db.Close(), rt.srv.registration.close())
}
func problem(e error) error {
	switch {
	case errors.Is(e, forbidden):
		return service.New(403, "forbidden", "관리 권한 또는 변경 범위를 확인하세요")
	case errors.Is(e, conflict):
		return service.New(409, "conflict", "다시 불러온 뒤 반영하세요")
	case errors.Is(e, invalid):
		return service.New(400, "invalid", "입력값을 확인하세요")
	default:
		return service.New(503, "unavailable", "현재 권한을 확인할 수 없습니다")
	}
}
func Admit(c tm.Context, b tm.Backing) error {
	gc, _ := tm.GoContext(c).Value(gin.ContextKey).(*gin.Context)
	if gc == nil {
		return problem(forbidden)
	}
	gc.Header("Cache-Control", "no-store")
	gc.Header("X-Content-Type-Options", "nosniff")
	gc.Header("Referrer-Policy", "no-referrer")
	r := gc.Request
	actor, e := tm.Arg[string](c, b, "email")
	emails := r.Header.Values("X-Tongmun-Email")
	if e != nil || len(emails) != 1 || emails[0] != actor || !human(actor) {
		return service.New(401, "unauthorized", "통문 신원을 확인하세요")
	}
	if r.Method != http.MethodGet && !sameWebOrigin(r) {
		return problem(forbidden)
	}
	rt := current.Load()
	if rt == nil {
		return problem(nil)
	}
	ctx, cancel := context.WithTimeout(tm.GoContext(c), 5*time.Second)
	defer cancel()
	x, e := rt.srv.load(ctx)
	if e != nil {
		return problem(e)
	}
	if !x.admin(actor) {
		return problem(forbidden)
	}
	return b.Set(c, "email", actor)
}
func Page(c tm.Context, b tm.Backing) error {
	html := pageHTML()
	hash := func(tag string) string {
		_, tail, _ := strings.Cut(html, "<"+tag+">")
		data, _, _ := strings.Cut(tail, "</"+tag+">")
		h := sha256.Sum256([]byte(data))
		return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	if e := b.Set(c, "content", html); e != nil {
		return e
	}
	return b.Set(c, "policy", "default-src 'none'; script-src "+hash("script")+"; style-src "+hash("style")+"; img-src data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
}
func ReadState(c tm.Context, b tm.Backing) error {
	actor, e := tm.Arg[string](c, b, "email")
	if e != nil {
		return problem(forbidden)
	}
	rt := current.Load()
	if rt == nil {
		return problem(nil)
	}
	ctx, cancel := context.WithTimeout(tm.GoContext(c), 5*time.Second)
	defer cancel()
	x, e := rt.srv.load(ctx)
	if e != nil {
		return problem(e)
	}
	if !x.admin(actor) {
		return problem(forbidden)
	}
	for name, val := range map[string]any{"version": int64(x.Version), "subjects": x.Subjects, "roles": x.Roles, "resources": x.Resources, "policies": x.Policies, "delegations": x.Delegations, "history": x.History} {
		if e = b.Set(c, name, val); e != nil {
			return e
		}
	}
	return nil
}
func SaveState(c tm.Context, b tm.Backing) error {
	actor, e := tm.Arg[string](c, b, "email")
	if e != nil {
		return problem(forbidden)
	}
	rt := current.Load()
	if rt == nil {
		return problem(nil)
	}
	vals := map[string]any{}
	for _, k := range []string{"version", "subjects", "roles", "resources", "policies", "delegations"} {
		v, ok := b.Get(c, k)
		if !ok || v == nil {
			return problem(invalid)
		}
		if rows, ok := v.([]any); ok && k == "delegations" {
			for _, row := range rows {
				if m, ok := row.(map[string]any); ok {
					if value, found := m["expires-at"]; found {
						m["expires_at"] = value
						delete(m, "expires-at")
					}
				}
			}
		}
		vals[k] = v
	}
	raw, e := json.Marshal(vals)
	if e != nil {
		return problem(invalid)
	}
	var next state
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&next); e != nil {
		return problem(invalid)
	}
	ctx, cancel := context.WithTimeout(tm.GoContext(c), 5*time.Second)
	defer cancel()
	if _, e = rt.srv.update(ctx, actor, next); e != nil {
		return problem(e)
	}
	return ReadState(c, b)
}
