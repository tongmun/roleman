# RoleMan 관리 화면

통문이 인증한 관리자는 `/roleman/`에서 주체, 역할, 자원, 정책, 위임, 판정 이력을 관리한다. 탭은 같은 화면에서 전환한다. PC에서는 목록 옆에 상세 정보를 표시하고 좁은 화면에서는 항목을 선택한 뒤 닫으면 목록으로 돌아간다.

- 프론티어는 역할을 직접 부여받지 않는다. 관리자는 본인의 권한 범위 안에서 세션과 만료 시각을 지정해 위임한다. 모든 경로를 허용하려면 따로 선택해야 한다.
- 정책 화면에서 빌드에 포함한 Tangdown 인가 사안을 읽고 역할별 자원과 행위의 허용 설정을 변경한다. 사안 원문은 저장소에서 수정한 후 다시 빌드한다.
- 기존 버전으로 덮어쓰기를 시도하면 서버가 거절한다. 새로고침해 최신 내용을 확인한 다음 다시 적용한다.
- 판정 이력은 최근 100건을 보여 준다. 실제 업무 실행 결과는 해당 서비스에서 확인한다.

## 빌드

용골이 [STML 화면과 컴포넌트](../../../../frontend/roleman.html), OpenCLI, OpenAPI를 함께 검사한다. `yongl gen` 한 번으로 Go 서버와 React 페이지를 생성한다. 컴포넌트는 동일 출처의 `/api/roleman/state`로만 조회와 변경을 요청한다. 연결 정보와 인증을 브라우저 저장소에 쓰지 않는다.

Node.js 22, npm, Go와 OpenCLI·OpenAPI·웹 화면 동시 생성을 지원하는 용골이 필요하다. 저장소 루트에서 실행한다.

```sh
UI=yongol/cli/custom/pkg/iam/ui
npm --prefix "$UI" ci --ignore-scripts
export YONGOL_TAILWIND_CLI="$PWD/$UI/node_modules/.bin/tailwindcss"
yongl check yongol
yongl gen yongol artifacts
npm --prefix "$UI" run build
npm --prefix "$UI" test
go build -C artifacts/backend -o roleman ./cmd/roleman
```

브라우저 시험에는 Playwright의 Chromium이 필요하다. 이미 설치된 Chromium 실행 파일을 사용하려면 `CHROMIUM`에 그 경로를 지정한다. 시험은 서버와 같은 통문 Go SDK의 `ui.Render`로 소나무 홈 링크와 공통 CSS를 넣고, 격리된 모의 응답과 합성 자료로 320·390·1280·1440px 화면을 검사한다.

화면 또는 `services/decision/Authorize.md`를 변경하면 위 순서로 다시 빌드한다. 별도 산출 경로를 사용한다면 `npm --prefix "$UI" run build -- /절대경로/산출폴더`로 같은 폴더를 지정한다.

화면 빌드는 용골이 만든 `frontend/cli/src`에서 앱 페이지와 컴포넌트를 가져와 타입 검사하고, 인가 사안 원문·React·CSS를 모두 포함한 HTML을 만든다. `backend/pkg/iam/ui.html`과 다음 생성 때 사용할 `../ui.html`을 함께 갱신한다. Go가 이 파일을 실행 파일에 내장하므로 배포 시 외부 CDN과 Node.js는 필요하지 않다.
