package iam

import (
	"errors"
	"roleman/internal/tangdown/cli/services/decision"

	"github.com/tangine/tangine/go/pkg/tangine"
)

// facts는 서비스가 확인한 한 요청의 사실이다. 위임 관련 값은 모두 같은 위임에서 온다.
// Known은 요청한 행위의 정책과 판단에 필요한 사실을 확인했을 때에만 참이다.
type facts struct {
	Known, Active, ResourceActive, Direct, Delegated      bool
	ScopeOK, SessionOK, TimeOK, DelegatorOK, ConditionsOK bool
}

var errDecision = errors.New("인가 판정과 근거를 확인할 수 없습니다")

// decide는 요청마다 새 맥락으로 생성된 사안 한 건을 평가한다.
// Tangdown이 판정 오류를 panic으로 전달해도 허용으로 처리하지 않는다.
func decide(f facts) (verdict string, reasons []string, err error) {
	defer func() {
		if recover() != nil {
			verdict, reasons, err = "insufficient", nil, errDecision
		}
	}()
	ctx := tangine.NewContext()
	ctx.Set("known", f.Known)
	ctx.Set("active", f.Active)
	ctx.Set("resource", f.ResourceActive)
	ctx.Set("conditions", f.ConditionsOK)
	ctx.Set("direct", f.Direct)
	ctx.Set("delegated", f.Delegated)
	ctx.Set("scope", f.ScopeOK)
	ctx.Set("session", f.SessionOK)
	ctx.Set("time", f.TimeOK)
	ctx.Set("delegator", f.DelegatorOK)
	v, _ := decision.CheckingInga(ctx, nil)
	judgments, _ := ctx.Get("judgments")
	records, _ := judgments.(map[string]any)
	record, _ := records["인가"].(map[string]any)
	rows, _ := record["results"].([]tangine.EvalResult)
	if len(rows) != 1 || rows[0].Verdict != v || len(rows[0].Trace) == 0 {
		return "insufficient", nil, errDecision
	}
	for _, entry := range rows[0].Trace {
		reason, ok := traceReason(ctx, entry)
		if !ok {
			return "insufficient", nil, errDecision
		}
		reasons = append(reasons, reason)
	}
	if !f.Known {
		return "insufficient", reasons, nil
	}
	if v == 1 {
		return "allow", reasons, nil
	}
	return "deny", reasons, nil
}

// Trace에서 평가된 사실만 고정 문구로 바꾼다. Ground, Evidence나 세션 값은 내보내지 않는다.
func traceReason(ctx tangine.Context, entry tangine.TraceEntry) (string, bool) {
	if len(entry.Backing) != 1 {
		return "", false
	}
	input, ok := entry.Backing[0].(tangine.InSpec)
	if !ok || input.Name != "value" {
		return "", false
	}
	ref, ok := input.Value.(tangine.CtxRef)
	if !ok || len(ref.Path) != 1 {
		return "", false
	}
	labels, ok := factLabels[ref.Path[0]]
	if !ok {
		return "", false
	}
	value, _ := entry.Backing.Get(ctx, "value")
	truth, ok := value.(bool)
	if truth {
		return labels[1], ok
	}
	return labels[0], ok
}

var factLabels = map[string][2]string{
	"known":      {"정책 또는 필수 사실 미확인", "정책과 필수 사실 확인"},
	"active":     {"주체 비활성", "주체 활성"},
	"resource":   {"자원 비활성", "자원 활성"},
	"conditions": {"업무 조건 미충족", "업무 조건 충족"},
	"direct":     {"직접 권한 없음", "직접 권한 있음"},
	"delegated":  {"위임 없음 또는 회수됨", "위임 유지"},
	"scope":      {"위임 범위 초과", "위임 범위 일치"},
	"session":    {"위임 세션 불일치", "위임 세션 일치"},
	"time":       {"위임 기간 밖", "위임 기간 안"},
	"delegator":  {"위임자 권한 없음", "위임자 권한 있음"},
}
