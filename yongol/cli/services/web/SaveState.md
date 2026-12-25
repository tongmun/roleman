# 권한 관리

## tangdown:주제

- 이 문서는 `web` 의 `SaveState` 이다

## tangdown:참조

- `관리` 은 `consumer/pkg/iam` 에서 참조한다
- `response` 은 `tangstd/response` 에서 참조한다

## tangdown:업무

- `SaveState` 을 한다면
  1. {email: 맥락["query"]["x-tongmun-email"]} 로 `관리`.`Admit` 해서 {email: 맥락["reader"]["email"]} 에 쓴다
  2. {email: 맥락["reader"]["email"], version: 맥락["request"]["version"], subjects: 맥락["request"]["subjects"], roles: 맥락["request"]["roles"], resources: 맥락["request"]["resources"], policies: 맥락["request"]["policies"], delegations: 맥락["request"]["delegations"]} 로 `관리`.`SaveState` 해서 {version: 맥락["result"]["version"], subjects: 맥락["result"]["subjects"], roles: 맥락["result"]["roles"], resources: 맥락["result"]["resources"], policies: 맥락["result"]["policies"], delegations: 맥락["result"]["delegations"], history: 맥락["result"]["history"]} 에 쓴다
  3. {version: 맥락["result"]["version"], subjects: 맥락["result"]["subjects"], roles: 맥락["result"]["roles"], resources: 맥락["result"]["resources"], policies: 맥락["result"]["policies"], delegations: 맥락["result"]["delegations"], history: 맥락["result"]["history"]} 로 `response`.`JSON` 한다
