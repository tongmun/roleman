# RoleMan · 롤맨

![버전 v0.0.1](https://img.shields.io/badge/version-v0.0.1-444444) [![통문 설치판 v0.0.1](https://img.shields.io/badge/tongctl-v0.0.1-222222)](https://github.com/tongmun/tongctl/releases/tag/v0.0.1)

**이 주체가 지금 이 자원에 이 행위를 수행할 수 있는가?**

RoleMan은 사람·프론티어·토문의 권한과 위임을 관리하는 용골 기반 쿠버토문이다. 인증은 통문이 담당한다. [인가 사안](yongol/cli/services/decision/Authorize.md)은 주체의 역할, 자원의 상태, 위임자와 요청자의 관계를 하나의 Tangdown 그래프에서 평가한다. 각 서비스가 판정과 자체 업무 검사를 거쳐 실행한다.

## 동작 범위

- 통문 뒤에서 역할·주체·자원·정책·위임을 관리하고 최근 판정 100건을 열람한다.
- 웹 저장 요청은 같은 출처의 HTTPS만 허용한다. 로컬 게이트에서는 통문이 넣은 `X-Tongmun-Local-Origin`과 브라우저의 `Origin`, 요청의 `Host`가 모두 같은 `http://localhost:<포트>`를 가리킬 때만 HTTP 저장을 허용한다. 통문은 외부에서 받은 로컬 표시를 제거하며 RoleMan의 웹 포트는 통문만 접근할 수 있어야 한다.
- 내부 서비스는 mTLS로 요청 시점의 인가 여부를 질의한다. 감사 재심사를 켜면 MsgMan에서 audit.incident만 구독한다.
- PostgreSQL에 정책 원본, 변경자와 버전별 스냅샷, 판정 시각·요청 ID·행위·버전·결론·Trace 요약을 저장한다. 세션의 접근 토큰이나 사진, 문서 본문은 보내지 않는다. 위임의 세션 항목에는 비밀이 아닌 세션 식별자를 사용한다.
- PushMan과의 연결은 시험용 호출 측과 로컬 Git 원격으로 검증한다. 현재 실제 PushMan이 모든 반출 전에 RoleMan을 호출하는 것은 아니다. 운영 통문 서비스 등록, 운영 정책 설정, 장애 복구 및 이력 보존 주기 확정은 별도 작업이다.

## 준비와 실행

Go 1.27.5와 OpenCLI·OpenAPI·React 복합 구성을 지원하는 용골이 필요하다. 기존 MFV-076 규칙으로 이 조합을 거부하는 용골에서는 생성할 수 없다. 용골이 STML 화면과 백엔드를 함께 생성한 뒤 [React 화면 빌드](yongol/cli/custom/pkg/iam/ui/README.md)로 내장 HTML을 갱신한다.

```sh
UI=yongol/cli/custom/pkg/iam/ui
npm --prefix "$UI" ci --ignore-scripts
export YONGOL_TAILWIND_CLI="$PWD/$UI/node_modules/.bin/tailwindcss"
yongl check yongol
yongl gen yongol artifacts
artifacts="$PWD/artifacts"
npm --prefix "$UI" run build -- "$artifacts"
cd artifacts/backend
go build -o roleman ./cmd/roleman
./roleman serve --help
```

| 설정 | 용도 |
|---|---|
| DATABASE_URL | RoleMan 전용 PostgreSQL. 계정은 자기 스키마에만 표 생성과 읽기·쓰기가 가능해야 한다 |
| ROLEMAN_ADMIN_EMAILS | 빈 DB에서만 사용할 통문 관리자 이메일. 소문자로 입력하고 쉼표로 구분한다 |
| ROLEMAN_BOOTSTRAP_TRMAN | 빈 데이터베이스에서 true로 명시하면 최초 관리자에게 TRMan Catalog 조회를 추가한다. 로컬 전용 최초 관리자는 TRMan·GateMan·MsgMan·AuditMan 현황판도 조회할 수 있다. 기본은 false다 |
| ROLEMAN_TLS_CERT_FILE, ROLEMAN_TLS_KEY_FILE | 8443 서버용 인증서와 개인 키의 파일 경로 |
| ROLEMAN_CLIENT_CA_FILE | 내부 서비스를 식별할 전용 클라이언트 CA 파일 |

[쿠버네티스 구성](k8s/README.md)으로 네트워크 경계를 마련한 후 `roleman serve`를 실행한다. **8080은 통문 파드만 접근할 수 있어야 한다.** 통문이 확인한 이메일을 헤더에서 읽으므로 외부에 직접 열어서는 안 된다. 8443은 클라이언트 인증서를 요구한다. DB 또는 TLS 준비에 실패하면 서비스를 시작하지 않는다.

## 관리 절차

1. 통문에서 인증을 마친 뒤 FrontMan의 MAN 목록에서 RoleMan을 연다. 처음에는 관리자가 관리 화면만 사용할 수 있다.
2. 업무 역할을 추가하고 자원 ID·담당 서비스·허용 행위를 지정한다. 예를 들어 `publisher` 역할에 `pushman` 서비스의 `team/app` 자원에 대한 `export` 행위를 부여한다.
3. 관리자는 다른 주체에게만 역할을 부여한다. 프론티어는 직접 역할을 받지 않는다. 관리자 자신에게 새 권한을 더할 수 없으므로, 관리자도 업무 권한을 받으려면 다른 관리자가 부여해야 한다.
4. 현재 업무 권한을 가진 관리자 본인이 프론티어에게 유효 기한·세션·대상·행위·경로를 한정해 위임할 수 있다. 타인의 위임은 회수할 수 있다. 같은 수임자·자원·행위·세션에 활성 위임은 하나만 둔다. 위임 범위를 바꾸려면 해당 위임을 수정하거나 회수한다.
5. 경로는 저장소 기준 상대 경로로 정확히 일치해야 한다. 위임에 `["README.md"]`를 적으면 소스 파일이 하나라도 섞이거나 요청 경로가 비어 있을 때 실행할 수 없다. **위임의 빈 경로 배열은 전체 경로**를 의미한다. 만료 시각은 RFC 3339로 지정한다.
6. 판정 이력에서 요청 ID와 근거를 확인한다. 업무 실행 결과는 호출 서비스가 같은 요청 ID로 기록해야 한다.

웹 화면은 `GET /roleman/`, 상태 조회와 저장은 `GET`과 `PUT /api/roleman/state`다. [OpenAPI 명세](yongol/cli/api/openapi.yaml)를 따른다. 읽기 전용 history는 저장 요청에 넣지 않는다. 저장 시 버전 충돌은 409로 응답한다. 통문이 보존한 Host와 HTTPS Origin이 일치해야 한다. 관리자 초기화 설정은 이미 저장된 권한을 덮어쓰지 않는다.

## 내부 서비스 인가 요청

`POST /v1/authorize`는 내부 mTLS 8443 전용이다. 통문이 중계하는 웹 API에서 이 경로를 열지 않는다. 인증서의 CN과 DNS SAN이 모두 대상 자원의 담당 서비스 이름과 일치해야 한다. 서비스는 요청자의 신원, 세션, 변경 경로 전체와 업무 조건을 직접 확인하여 전송해야 한다.

```json
{
  "request_id": "example-17",
  "actor": "codex",
  "session": "session-17",
  "resource": "team/app",
  "action": "export",
  "paths": ["README.md"],
  "conditions_ok": true
}
```

| 결과 | 처리 |
|---|---|
| 200, allow | 요청 ID와 버전을 확인하고 서비스의 업무 검사를 거친다 |
| 200, deny | 확정된 필수 조건 위반. 실행하지 않는다 |
| 200, insufficient | 주체·정책·조건 등 필수 근거 미확인. 실행을 보류한다 |
| 400, 403, 415 | 요청 형식, 서비스 범위 또는 콘텐츠 형식을 확인한다 |
| 503, 통신 오류, 응답 불일치 | 실행하지 않는다. 원인을 해소한 뒤 새로 판정한다 |

응답은 `request_id`, `decision`, `version`, `trace`를 담는다. 판정 결과는 접근 토큰이 아니다. 호출 서비스가 대상 커밋, 목적지나 업무 방침의 변화를 감지하면 실행 전에 새로 확인한다.

통문 전용 허용 응답에는 `valid_until`도 포함한다. UTC RFC3339Nano 시각으로 판정 시각부터 최대 60초이며, 위임이 먼저 끝나면 그 시각까지다. 통문은 활성 WSS가 있으면 연결들이 공유하는 mTLS `GET /v1/version`으로 현재 정책판 `{"version":1}`을 확인한다. 이 조회는 판정 이력을 생성하지 않는다. 정책판이 바뀌거나 기한이 끝나면 다시 인가를 확인한다. 응답이 없거나 확인할 수 없으면 연결을 유지하지 않는다. 판정 요청의 `request_id`는 응답과 판정 이력에 그대로 남긴다.

## 검증

생성된 `artifacts/backend`에서 `go test -race ./...`와 `go vet ./...`를 실행한다. 10개 사실의 1,024가지 조합과 Trace를 확인한다. `ROLEMAN_TEST_DB_URL`은 반드시 격리한 시험 DB로 설정한다. 이 값이 없으면 PG 연동 시험은 건너뛴다. 실제 Git 반출 시험에는 PATH의 시험용 PushMan 실행 파일과 PostgreSQL 도구도 필요하다. 실제 GitHub나 운영 클러스터는 사용하지 않는다.

## 통문 중계 권한

통문은 사용자 인증 직후 HTTPS 중계와 WSS 연결을 허용할지 8443에서 질의한다. 통문 인증서의 CN과 DNS SAN은 모두 `tongmun`이어야 한다. `route/<서비스 경로명>`은 통문이 담당하는 중계 자원이다. 통문은 PushMan의 저장소나 다른 서비스의 고유 자원을 직접 판정할 권한이 없다.

- HTTPS 행위는 `yongl gen`이 만든 `authz.json`의 작업 ID로 구분한다. 경로·메서드와 일치하는 행위만 통문이 질의한다.
- 첫 설치에서만 관리자 역할에 `route/front`의 RootPage·FrontPage·FrontSlashPage·Home, `route/roleman`의 ManagePage·ReadState·SaveState를 부여한다. 설치자가 명시적으로 승인할 때만 route/trman의 Catalog 조회도 부여한다. Change와 저장소 반출은 별도 승인이 필요하다. 재시작은 회수된 권한을 복구하지 않는다.
- 위 설정을 켜고 단일 로컬 계정 `local@localhost.invalid`로 새로 설치할 때만 아래 현황판 조회 정책을 함께 만든다. 통문이 발급한 로컬 웹 세션에서 해당 관리자가 사용하며, 고급 모드나 위임 세션에는 적용하지 않는다. 기존 설치에 추가하거나 재시작 시 회수된 정책을 되살리지 않는다. 과거 DB에 남은 `local/ReadStatus`는 로컬 웹 세션의 조회 근거가 아니다. 명시적으로 부여한 일반 `ReadStatus` 권한은 그대로 유효하다.

| 화면 | 자원 | 필요 정책 |
|---|---|---|
| `GET /trman/` | `route/trman` | `local/RegistryPage`와 `Catalog` |
| `GET /gateman/` | `route/gateman` | `local/ReadPage` |
| `GET /msgman/` | `route/msgman` | `local/StatusPage` |
| `GET /auditman/` | `route/auditman` | `local/AuditPage` |
- 외부 책상토문은 `tomun/<인스턴스>` 주체로 `route/tongmun`의 `connect`를, 프론티어는 `frontier/<인스턴스>`로 `connectFrontier`를 요청한다. 세션은 통문이 확인한 승인 세대를 넣는다. 프론티어는 `grantor`에 서버가 인증한 실제 위임자 이메일을 추가해야 한다. 위임자·세션·자원·행위가 같은 위임 한 건에 묶여야 한다.
- 최초 관리자 권한까지 모두 회수한 경우 환경 변수만 바꿔 복원할 수 없다. 운영 전 별도 복구 절차가 필요하다.

## 쿠버토문의 메시지 권한

`POST /v1/workload-policy`는 mTLS 클라이언트 CN과 DNS SAN이 모두 `trman`인 TRMan 전용이다. **토문 자체가 발행·구독하는 권한만 확정한다.** 사용자가 요청한 업무의 위임이나 파드 생성 권한과 구별한다.

1. 관리자가 `tomun/demo` 주체와 `msgman` 담당 자원 `topic/demo.done`, `topic/demo.ask`를 등록한다. 역할에 각각 `publish`, `subscribe` 행위를 부여한다.
2. TRMan은 등록·변경·갱신 시 다음과 같이 전체 범위를 신청한다.

```json
{"name":"demo","generation":2,"publish":["demo.done"],"subscribe":["demo.ask"]}
```

3. RoleMan은 동일한 정책 버전에서 활성 주체와 신청한 각 주제의 권한을 확인한다. 모든 항목을 허용하는 경우에만 신청한 두 배열을 순서대로 돌려준다. 하나라도 불충분하거나 거부되면 두 배열 모두 비운다. 신청 주제가 없어도 등록된 활성 토문이어야 한다.
4. 응답은 요청의 네 필드와 `decision`, `version`, `valid_until`로 구성한다. `generation`은 TRMan의 신청 세대이고 `version`은 RoleMan의 정책 버전이다. 허용은 발급 시각부터 최대 60초간 유효하다. 거부와 근거 부족은 즉시 만료한다.
5. TRMan이 MsgMan 승인 원장에 반영한다. MsgMan은 발행·구독·전달마다 로컬 원장을 확인하므로 RoleMan에 매번 질의할 필요가 없다. 정지·퇴역은 갱신을 기다리지 않고 회수한다. 장애 중에는 만료된 권한을 다시 쓰지 않는다.

## 감사 재심사와 작업 생성

RoleMan은 MsgMan에서 auditman이 보고한 audit.incident 중 전역 또는 roleman 지정 메시지만 받는다. [구독 설정](k8s/README.md)을 생략하면 실행하지 않는다. 실관측에서 서비스명이 주체와 일치하는 open·repeated 사건 중 unexplained·unversioned가 대상이다. 승인 세대가 시작되기 전 관측과 합성 사건은 제외한다. 사건의 대상 이름은 토문 등록명과 정확히 일치해야 한다. 보고된 행위자나 게시물 내용으로 권한을 추론하지 않는다.

재심사는 해당 토문의 마지막 승인 주제 전체를 현재 정책으로 다시 판정한다. 메시지 ID로 중복을 제거하고 판정과 근거 저장 후 ACK한다. TRMan의 다음 갱신도 같은 세대와 정책판에 재심사 기록이 있는지 확인하고 최신 판정을 집행한다. 명시적 deny만 회수 대상이며, 권한이 여전히 유효하면 유지한다. 통신 장애나 근거 부족은 갱신하지 않고 기존 권한이 만료된다. 감사 보고만으로 정지하지 않는다. 새 세대 승인 후 이전 세대 갱신이나 같은 세대의 주제 변경은 409다.

신규 작업 파드에 한해서 TRMan이 mTLS로 POST /v1/authorize 를 호출한다. 요청 예시는 다음과 같다.

```json
{"request_id":"job-0001","actor":"tomun/demo","session":"generation/2","resource":"task/demo/summarize/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","action":"create","paths":[],"conditions_ok":true}
```

작업 자원의 담당 서비스는 trman이다. 이름과 임무는 영문 소문자로 시작하고 숫자·하이픈을 허용하는 50자 이내 이름이다. 마지막 칸은 TRMan이 실제 승인판의 생성 범위로 계산한 SHA-256 소문자 64자리다. 최신 승인 세대, 활성 토문, 임무와 범위가 일치하는 직접 권한을 모두 확인한다. 세션 위임은 사용할 수 없다. 60초 제한은 메시지 권한에만 적용한다. 요청자 확인, 요청 중복 처리와 실제 생성은 TRMan이 맡는다. Kubernetes의 기존 워크로드 복구와 스케줄링에는 개입하지 않는다.

## TRMan 웹 등록 확인

CertMan용 선택 연동이다. 미설정 시 관측을 시작하지 않는다. 설정 시 두 값이 모두 필요하다.

- `ROLEMAN_WEB_DATABASE_URL`은 TRMan과 같은 데이터베이스에서 최소 권한 역할 `trman_web_roleman`으로 접속한다. 운영에서는 TLS 서버 검증과 별도 비밀번호 파일을 사용한다.
- `ROLEMAN_WEB_CONTRACT_DIR`은 검토한 불변 파일 세 개의 절대 경로다. `release.json`은 name, version, digest, port를 담는다. `openapi.yaml`과 용골이 생성한 `authz.json`은 원본 바이트로 SHA-256을 구한다.

기동 직후와 이후 20초마다 유효한 `trman.web_desired`의 세대·토큰·버전·이미지·경로·서비스·포트·명세 지문을 대조한다. 기존 관리자 한 명이 ReadPage·CommandSet·ReadStatus 세 작업을 모두 허용받았을 때만 `trman.web_receipts`에 관측을 확인한다. 관측은 권한을 만들지 않는다. 동적 경로를 인가할 때도 유효 등록을 다시 확인한다. 만료나 장애가 발생하면 인가를 보류한다. 이 설정은 기존 정적 서비스의 권한을 변경하지 않는다.
