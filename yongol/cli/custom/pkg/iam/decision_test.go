package iam

import (
	"slices"
	"testing"
)

func TestAuthorizationTrace(t *testing.T) {
	for _, tc := range []struct {
		name         string
		change       func(*facts)
		want, reason string
	}{
		{"위임", func(*facts) {}, "allow", "위임자 권한 있음"},
		{"회수", func(f *facts) { f.Delegated = false }, "deny", "위임 없음 또는 회수됨"},
		{"기간", func(f *facts) { f.TimeOK = false }, "deny", "위임 기간 밖"},
		{"범위", func(f *facts) { f.ScopeOK = false }, "deny", "위임 범위 초과"},
		{"세션", func(f *facts) { f.SessionOK = false }, "deny", "위임 세션 불일치"},
		{"위임자", func(f *facts) { f.DelegatorOK = false }, "deny", "위임자 권한 없음"},
		{"정지", func(f *facts) { f.Direct = true; f.Active = false }, "deny", "주체 비활성"},
		{"자원", func(f *facts) { f.Direct = true; f.ResourceActive = false }, "deny", "자원 비활성"},
		{"업무", func(f *facts) { f.Direct = true; f.ConditionsOK = false }, "deny", "업무 조건 미충족"},
		{"미확인", func(f *facts) { f.Direct = true; f.Known = false }, "insufficient", "정책 또는 필수 사실 미확인"},
		{"직접", func(f *facts) { f.Direct = true; f.Delegated = false }, "allow", "직접 권한 있음"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := facts{Known: true, Active: true, ResourceActive: true, Delegated: true, ScopeOK: true, SessionOK: true, TimeOK: true, DelegatorOK: true, ConditionsOK: true}
			tc.change(&f)
			got, reasons, err := decide(f)
			if err != nil || got != tc.want || !slices.Contains(reasons, tc.reason) {
				t.Fatalf("got %q %v %v, want %q with %q", got, reasons, err, tc.want, tc.reason)
			}
		})
	}
}

// 권한과 유효한 위임이 동시에 있어도 필수 조건을 상쇄할 수 없다.
func TestAuthorizationTruthTable(t *testing.T) {
	for bits := 0; bits < 1<<10; bits++ {
		var f facts
		flags := []*bool{&f.Known, &f.Active, &f.ResourceActive, &f.Direct, &f.Delegated, &f.ScopeOK, &f.SessionOK, &f.TimeOK, &f.DelegatorOK, &f.ConditionsOK}
		for i, flag := range flags {
			*flag = bits&(1<<i) != 0
		}
		want := "deny"
		validDelegation := f.Delegated && f.ScopeOK && f.SessionOK && f.TimeOK && f.DelegatorOK
		if !f.Known {
			want = "insufficient"
		} else if f.Active && f.ResourceActive && f.ConditionsOK && (f.Direct || validDelegation) {
			want = "allow"
		}
		got, reasons, err := decide(f)
		if err != nil || got != want || len(reasons) == 0 {
			t.Fatalf("%+v got %q %v %v, want %q", f, got, reasons, err, want)
		}
	}
}
