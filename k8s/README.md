# RoleMan을 Kubernetes에 올리기

표준 자원만 쓰고 모두 네임스페이스 `roleman` 안에 둔다. 비밀 값은 매니페스트에 없다. 명령은 저장소 루트에서 실행한다.

| 포트 | Service | 받는 상대 | 보호 |
|---|---|---|---|
| 8080 | `roleman-web.roleman.svc` | 통문 파드만 | NetworkPolicy. 신원은 통문이 넣은 `X-Tongmun-Email` |
| 8443 | `roleman.roleman.svc` | 통문·TRMan·PushMan·LogMan 파드만 | NetworkPolicy와 상호 TLS |

나가는 연결은 `postgres` 네임스페이스의 5432, 선택 감사 구독용 MsgMan 8443과 클러스터 DNS만 허용한다.

## 이미지 만들기

`Dockerfile`은 컴파일하지 않고 미리 빌드한 실행 파일만 담는다.

```sh
UI=yongol/cli/custom/pkg/iam/ui
npm --prefix "$UI" ci --ignore-scripts
export YONGOL_TAILWIND_CLI="$PWD/$UI/node_modules/.bin/tailwindcss"
yongl gen yongol artifacts
artifacts="$PWD/artifacts"
npm --prefix "$UI" run build -- "$artifacts"
(cd artifacts/backend && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o roleman ./cmd/roleman)
tag=$(git rev-parse --short=12 HEAD)
docker build -t "localhost:30500/roleman:$tag" .
docker push "localhost:30500/roleman:$tag"
```

`docker push`의 마지막 줄에 나온 다이제스트로 `k8s/roleman/kustomization.yaml`의 `newTag` 줄을 `digest: sha256:<64자>`로 바꾼다.

## 먼저 있어야 하는 것

### Secret (필수)

없거나 아래 키가 빠지면 파드가 뜨지 않는다.

| 이름 | 키 | 내용과 조건 |
|---|---|---|
| `roleman-db` | `pgpass` | 한 줄: `postgres.postgres.svc:5432:roleman:roleman:<비밀번호>`. 호스트·포트·데이터베이스·계정이 `DATABASE_URL`과 같아야 한다 |
| `roleman-tls` | `tls.crt` | 서버 인증서. DNS SAN에 `roleman.roleman.svc`, 용도에 서버 인증(`serverAuth`)이 있어야 한다 |
| | `tls.key` | 위 인증서의 개인 키 |
| | `ca.crt` | 통문·TRMan·PushMan·LogMan 클라이언트 인증서를 발급한 CA의 인증서. 인가 포트가 믿는 CA이므로 필요한 것만 넣는다. CA 개인 키는 넣지 않는다 |

- 공용 PostgreSQL에 데이터베이스 `roleman`과 계정 `roleman`이 있어야 한다. 표는 RoleMan이 처음 뜰 때 만들므로 계정에 표를 만들 권한이 필요하다. 통문 저장소의 `k8s/postgres/README.md`에 있는 토문 추가 절차를 `NAME=roleman`으로 따른다.
- 통문·TRMan·PushMan·LogMan 쪽에는 공통 이름(CN)과 DNS SAN에 모두 자기 서비스 이름(`tongmun`, `trman`, `pushman`, `logman`)이 있고 용도에 클라이언트 인증(`clientAuth`)이 있는 인증서와, RoleMan 서버 인증서를 확인할 CA가 필요하다.
- 비밀 값은 화면, 파일, 커밋에 남기지 않는다. 이미 있는 Secret은 다시 만들지 않는다.
- Secret을 바꾸면 `kubectl -n roleman rollout restart deployment/roleman`으로 다시 띄운다.

### ConfigMap (최초 설치에만 필수)

| 이름 | 키 | 내용과 조건 |
|---|---|---|
| `roleman-access` | `admin-emails` | `ROLEMAN_ADMIN_EMAILS`의 값. 쉼표로 구분한 소문자 이메일을 받는다 |

매니페스트의 기본은 비어 있다. **빈 데이터베이스에 관리자 없이 띄우면 초기화가 실패한다.** 그래서 처음 띄우기 전에 관리자를 한 명 이상 넣는다. 상태가 저장된 뒤에는 이 값을 쓰지 않으므로 ConfigMap이 없어도 된다. 이메일을 매니페스트에 적어 커밋하지 않는다.

## 올리기

```sh
kubectl apply -f k8s/roleman/namespace.yaml
# 위의 Secret을 만든다. 최초 설치면 ConfigMap도 만든다.
kubectl diff -k k8s/roleman
kubectl apply -k k8s/roleman
kubectl -n roleman rollout status deployment/roleman
```

통문의 서비스 목록에는 원본을 `http://roleman-web.roleman.svc:8080`으로 등록한다.

## 확인할 것

- **처음 띄우기 전에** CNI가 NetworkPolicy를 집행하는지 확인하고, 띄운 직후 다른 파드에서 8080과 8443이 실제로 막히는지 확인한다. 집행하지 않는 CNI에서는 정책이 있어도 막히지 않는다. 8080은 헤더로 신원을 받으므로 특히 중요하다.
- 노드 자체에서 오는 접속은 NetworkPolicy만으로 막을 수 없다.
- DNS 허용 규칙은 `kube-system`의 `k8s-app: kube-dns` 파드를 가리킨다. DNS 구성이 다른 클러스터에서는 맞춰 바꾼다.
- 상태 확인은 포트가 열렸는지만 본다. 준비 상태여도 PostgreSQL 연결이 정상이라는 뜻은 아니다.
- 파드는 하나이고 새 판으로 바꿀 때 옛 파드를 먼저 내린다. 그 사이에는 판정을 받을 수 없다.

## AuditMan 재심사 연결

MsgMan 원장에 roleman 구독 범위 audit.incident와 auditman 발행 범위를 등록한다. roleman-msg Secret에 서비스 인증서와 분리한 WSS 클라이언트 tls.crt, tls.key, ca.crt를 두고 roleman-access의 msgman-url을 wss://msgman.msgman.svc:8443/ws 로 설정한 뒤 재기동한다. 주소를 두지 않으면 구독은 꺼진다. 주소를 설정했는데 인증서가 없거나 신뢰 검증에 실패하면 재시도 로그를 확인한다. HTTP 준비 상태만으로 구독 정상 여부를 단정할 수 없다.

최초 설치에서 TRMan 카탈로그 조회까지 승인하려면 roleman-access ConfigMap의 bootstrap-trman에 문자열 `"true"`를 넣는다. 비워두면 부여하지 않는다. 기존 정책판이 있는 경우 설정을 변경해도 이미 회수한 권한이 복원되지 않는다.

이 설정을 켜고 최초 관리자를 `local@localhost.invalid` 한 명으로 지정하면 통문의 로컬 웹 세션에 한해 TRMan·GateMan·MsgMan·AuditMan [현황판 조회](../README.md)도 허용한다. TRMan 설치 현황판에는 `route/trman`의 `Catalog`와 `local/RegistryPage` 정책이 함께 필요하다. 고급 모드나 위임 세션에는 적용되지 않으며 명령·설치·변경 권한은 주지 않는다.
