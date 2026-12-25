package iam

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSharedManagementPage(t *testing.T) {
	page := pageHTML()
	if !strings.Contains(page, `href="/" aria-label="통문 홈"`) || !strings.Contains(page, `class="pine"`) ||
		strings.Contains(page, "{{TONGMUN_") || strings.Contains(page, "/*TONGMUN_UI*/") {
		t.Fatal("통문 공통 헤더와 CSS가 완성되지 않았습니다")
	}
}

func TestSameWebOrigin(t *testing.T) {
	const local = "http://localhost:18080"
	for _, tc := range []struct {
		host             string
		origins, markers []string
		want             bool
	}{
		{"role.example", []string{"https://role.example"}, nil, true},
		{"role.example", []string{"http://role.example"}, nil, false},
		{"role.example", []string{"http://role.example"}, []string{"http://role.example"}, false},
		{"role.example", []string{"https://other.example"}, nil, false},
		{"localhost:18080", []string{local}, []string{local}, true},
		{"localhost:65535", []string{"http://localhost:65535"}, []string{"http://localhost:65535"}, true},
		{"localhost:18080", []string{local}, nil, false},
		{"localhost:18080", nil, []string{local}, false},
		{"localhost:18080", []string{local, local}, []string{local}, false},
		{"localhost:18080", []string{local}, []string{local, local}, false},
		{"localhost:18080", []string{local}, []string{"http://localhost:18081"}, false},
		{"localhost:18081", []string{local}, []string{local}, false},
		{"localhost:18080", []string{"https://localhost:18080"}, []string{local}, false},
		{"localhost:80", []string{"http://localhost:80"}, []string{"http://localhost:80"}, false},
		{"localhost:65536", []string{"http://localhost:65536"}, []string{"http://localhost:65536"}, false},
	} {
		r := httptest.NewRequest(http.MethodPut, "/api/roleman/state", nil)
		r.Host = tc.host
		r.Header["Origin"] = tc.origins
		r.Header["X-Tongmun-Local-Origin"] = tc.markers
		if sameWebOrigin(r) != tc.want {
			t.Errorf("host=%q origin=%q local=%q want=%v", tc.host, tc.origins, tc.markers, tc.want)
		}
	}
}
