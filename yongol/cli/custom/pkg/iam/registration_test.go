package iam

import (
	"testing"
)

func TestWebEvidence(t *testing.T) {
	r := webRegistration{name: "certman", port: 8080, version: "0.1.0", image: "image", policy: "policy", spec: "spec", ops: []string{"CommandSet", "ReadStatus"}}
	b := binding{Generation: 2, Name: r.name, Token: "registration", Version: r.version, Digest: r.image, Service: "certman.certman.svc", Path: "/certman/", APIPath: "/api/certman/"}
	b.Web.Port = r.port
	b.Web.OpenAPI = r.spec
	b.Web.Policy = r.policy
	if !r.matches(b) {
		t.Fatal("정상 등록이 일치하지 않음")
	}
	for _, change := range []func(*binding){
		func(v *binding) { v.Generation = 0 }, func(v *binding) { v.Token = "" }, func(v *binding) { v.Name = "other" },
		func(v *binding) { v.Digest = "other" }, func(v *binding) { v.Path = "/other/" }, func(v *binding) { v.APIPath = "/api/other/" },
		func(v *binding) { v.Web.OpenAPI = "other" }, func(v *binding) { v.Web.Policy = "other" }, func(v *binding) { v.Web.Port++ },
		func(v *binding) { v.Service = "other" }, func(v *binding) { v.Version = "other" },
	} {
		copy := b
		change(&copy)
		if r.matches(copy) {
			t.Fatal("계약 불일치 승인")
		}
	}
	x := state{Subjects: []subject{{ID: "user@example.org", Kind: "human", Active: true, Roles: []string{"admin"}}}, Resources: []resource{{ID: "route/certman", Service: "tongmun", Active: true}}}
	for _, op := range r.ops {
		x.Policies = append(x.Policies, policy{Role: "admin", Resource: "route/certman", Action: op, Enabled: true})
	}
	if !r.approved(x) {
		t.Fatal("등록 가능한 정책 거부")
	}
	x.Policies[0].Enabled = false
	if r.approved(x) {
		t.Fatal("일부 권한만으로 등록 승인")
	}
}
