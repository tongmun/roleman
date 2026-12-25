package iam

import (
	"regexp"
	"strings"
)

// route/는 통문 전용 중계 자원이다. 개별 서비스의 원본 자원과 권한을 공유하지 않는다.
var routeID = regexp.MustCompile("^route/[a-z][a-z0-9-]{0,62}$")

func gatewayRoute(id string) bool { return routeID.MatchString(id) }

const localAdmin = "local@localhost.invalid"

// 외부 모드도 같은 관리자 ID를 쓴다. 통문이 발급한 로컬 웹 세션에서만
// 두 조회에 한해 별도 정책을 확인한다. 일반 정책과 위임의 범위는 그대로 둔다.
func (r request) localRegistryView(x state) bool {
	if r.Resource != "route/trman" || (r.Action != "RegistryPage" && r.Action != "ReadStatus") ||
		r.Actor != localAdmin || r.Grantor != "" || !strings.HasPrefix(r.Session, "local/") || r.Session == "local/" {
		return false
	}
	a := x.person(r.Actor)
	return x.admin(r.Actor) && x.direct(a, r.Resource, "Catalog") && x.direct(a, r.Resource, "local/"+r.Action)
}

// 빈 데이터베이스의 첫 트랜잭션에서만 관리자가 직접 관리 화면에 들어갈 권한을 준다.
// 재시작하면서 추가한 정책을 덮어쓰거나 회수된 권한을 되살리지 않는다.
func (x *state) bootstrapGateway(catalog bool) {
	if catalog {
		x.Resources = append(x.Resources, resource{ID: "route/trman", Service: "tongmun", Active: true})
		x.Policies = append(x.Policies, policy{Role: "admin", Resource: "route/trman", Action: "Catalog", Enabled: true})
		if len(x.Subjects) == 1 && x.admin(localAdmin) {
			x.Policies = append(x.Policies,
				policy{Role: "admin", Resource: "route/trman", Action: "local/RegistryPage", Enabled: true},
				policy{Role: "admin", Resource: "route/trman", Action: "local/ReadStatus", Enabled: true})
		}
	}
	for _, route := range []struct {
		id  string
		ops []string
	}{
		{"route/front", []string{"RootPage", "FrontPage", "FrontSlashPage", "Home"}},
		{"route/roleman", []string{"ManagePage", "ReadState", "SaveState"}},
	} {
		x.Resources = append(x.Resources, resource{ID: route.id, Service: "tongmun", Active: true})
		for _, op := range route.ops {
			x.Policies = append(x.Policies, policy{Role: "admin", Resource: route.id, Action: op, Enabled: true})
		}
	}
}
