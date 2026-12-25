package iam

import "regexp"

// route/는 통문 전용 중계 자원이다. 개별 서비스의 원본 자원과 권한을 공유하지 않는다.
var routeID = regexp.MustCompile("^route/[a-z][a-z0-9-]{0,62}$")

func gatewayRoute(id string) bool { return routeID.MatchString(id) }

// 빈 데이터베이스의 첫 트랜잭션에서만 관리자가 직접 관리 화면에 들어갈 권한을 준다.
// 재시작하면서 추가한 정책을 덮어쓰거나 회수된 권한을 되살리지 않는다.
func (x *state) bootstrapGateway(catalog bool) {
	if catalog {
		x.Resources = append(x.Resources, resource{ID: "route/trman", Service: "tongmun", Active: true})
		x.Policies = append(x.Policies, policy{Role: "admin", Resource: "route/trman", Action: "Catalog", Enabled: true})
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
