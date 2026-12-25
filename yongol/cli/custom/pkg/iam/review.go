package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tongmun/tongmun/go/pkg/tongmun"
)

var digestRE = regexp.MustCompile("^[a-f0-9]{64}$")

func taskOwner(id string) string {
	p := strings.Split(id, "/")
	if len(p) != 4 || p[0] != "task" || !workloadName.MatchString(p[1]) || !workloadName.MatchString(p[2]) || !digestRE.MatchString(p[3]) {
		return ""
	}
	return p[1]
}

func (r request) taskScope(ctx context.Context, tx *sql.Tx) (bool, error) {
	name := taskOwner(r.Resource)
	if name == "" || r.Actor != "tomun/"+name || r.Action != "create" || r.Grantor != "" || r.Paths == nil || len(r.Paths) != 0 {
		return false, nil
	}
	var generation int64
	err := tx.QueryRowContext(ctx, "SELECT generation FROM roleman_workloads WHERE name=$1 FOR SHARE", name).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return r.Session == "generation/"+strconv.FormatInt(generation, 10), err
}

// 세대가 바뀔 때만 주제와 최초 승인 시각을 교체한다.
func (q workloadRequest) remember(ctx context.Context, tx *sql.Tx) (bool, error) {
	raw, err := json.Marshal(q)
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO roleman_workloads AS old(name,generation,body) VALUES($1,$2,$3)
 ON CONFLICT(name) DO UPDATE SET generation=excluded.generation,body=excluded.body,
 since=CASE WHEN old.generation=excluded.generation THEN old.since ELSE clock_timestamp() END
 WHERE old.generation<excluded.generation OR (old.generation=excluded.generation AND old.body=excluded.body)`, q.Name, q.Generation, raw)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *server) reviewIncident(ctx context.Context, msg tongmun.Message) error {
	var a struct {
		Incident, Service, Status, Kind string
		Synthetic                       *bool
	}
	if msg.Publisher != "auditman" || msg.Topic != auditTopic || msg.Kind != "report" || msg.Recipient != nil && *msg.Recipient != "roleman" || !key(msg.ID) || json.Unmarshal(msg.Payload, &a) != nil || a.Synthetic == nil || *a.Synthetic || a.Service != msg.Subject || !workloadName.MatchString(a.Service) || !key(a.Incident) || a.Status != "open" && a.Status != "repeated" || (a.Kind != "unexplained" && a.Kind != "unversioned") || msg.OccurredAt.After(time.Now().Add(5*time.Second)) {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	x, err := read(ctx, tx, false)
	if err != nil {
		return err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, "SELECT body FROM roleman_workloads WHERE name=$1 AND since<=$2 FOR SHARE", a.Service, msg.OccurredAt).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var q workloadRequest
	if err = json.Unmarshal(raw, &q); err != nil {
		return err
	}
	// 신고 내용은 권한 입력으로 쓰지 않고 승인 세대와 현재 정책으로만 다시 판단한다.
	_, ev, err := q.evaluate(x, time.Now().UTC())
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO roleman_reviews VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING", msg.ID, a.Incident, q.Name, q.Generation, x.Version, ev.Decision)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if n == 0 || err != nil {
		return err
	}
	ev.Action = "audit-review"
	ev.RequestID = msg.ID
	if err = ev.save(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}
