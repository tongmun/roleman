package iam

import (
	"regexp"
	"slices"
	"strings"
)

// route/는 통문 전용 중계 자원이다. 개별 서비스의 원본 자원과 권한을 공유하지 않는다.
var routeID = regexp.MustCompile("^route/[a-z][a-z0-9-]{0,62}$")

func gatewayRoute(id string) bool { return routeID.MatchString(id) }

const localAdmin = "local@localhost.invalid"

// 로컬 웹 세션에 허용하는 화면은 서비스마다 하나뿐이다.
var localPages = []policy{
	{Role: "admin", Resource: "route/trman", Action: "local/RegistryPage", Enabled: true},
	{Role: "admin", Resource: "route/gateman", Action: "local/ReadPage", Enabled: true},
	{Role: "admin", Resource: "route/msgman", Action: "local/StatusPage", Enabled: true},
	{Role: "admin", Resource: "route/auditman", Action: "local/AuditPage", Enabled: true},
}

// local/은 정책 저장용 표시다. 통문이 요청하거나 위임할 실제 행위 이름이 아니다.
func localPageAlias(resource, action string) bool {
	return slices.Contains(localPages, policy{Role: "admin", Resource: resource, Action: action, Enabled: true}) ||
		(resource == "route/trman" && action == "local/ReadStatus")
}

// 외부 모드도 같은 관리자 ID를 쓴다. 통문이 발급한 로컬 웹 세션에서만
// localPages의 화면에 한해 별도 정책을 확인한다. 과거 DB의 local/ReadStatus는 인정하지 않는다.
// TRMan은 Catalog 권한도 필요하다. 일반 정책과 위임의 범위는 그대로 둔다.
func (r request) localRegistryView(x state) bool {
	page := policy{Role: "admin", Resource: r.Resource, Action: "local/" + r.Action, Enabled: true}
	if !slices.Contains(localPages, page) ||
		r.Actor != localAdmin || r.Grantor != "" || !strings.HasPrefix(r.Session, "local/") || r.Session == "local/" {
		return false
	}
	return x.admin(r.Actor) && slices.Contains(x.Policies, page) &&
		(r.Resource != "route/trman" || x.direct(x.person(r.Actor), r.Resource, "Catalog"))
}

// 빈 데이터베이스의 첫 트랜잭션에서만 관리자가 직접 관리 화면에 들어갈 권한을 준다.
// 재시작하면서 추가한 정책을 덮어쓰거나 회수된 권한을 되살리지 않는다.
func (x *state) bootstrapGateway(catalog bool) {
	if catalog {
		x.Resources = append(x.Resources, resource{ID: "route/trman", Service: "tongmun", Active: true})
		x.Policies = append(x.Policies, policy{Role: "admin", Resource: "route/trman", Action: "Catalog", Enabled: true})
	}
	if catalog && len(x.Subjects) == 1 && x.admin(localAdmin) {
		for _, page := range localPages {
			if page.Resource != "route/trman" {
				x.Resources = append(x.Resources, resource{ID: page.Resource, Service: "tongmun", Active: true})
			}
		}
		x.Policies = append(x.Policies, localPages...)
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
