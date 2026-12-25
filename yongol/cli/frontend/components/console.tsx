import { useEffect, useState, useRef, type FormEvent, type ReactNode } from 'react'

declare const AUTHORIZATION_RULES: string

const titles = {
  subjects: '주체',
  roles: '역할',
  resources: '자원',
  policies: '정책',
  delegations: '위임',
  history: '판정 이력',
}
type Tab = keyof typeof titles
const tabs = Object.keys(titles) as Tab[]
const kinds = { human: '사람', frontier: '프론티어', tomun: '토문' }
const outcomes = { allow: '가능', deny: '불가능', insufficient: '근거 부족' }
type Subject = { id: string; kind: keyof typeof kinds; active: boolean; roles: string[] }
type Role = { id: string }
type Resource = { id: string; service: string; active: boolean }
type Policy = { role: string; resource: string; action: string; enabled: boolean }
type Delegation = {
  id: string
  grantor: string
  grantee: string
  resource: string
  action: string
  session: string
  expires_at: string
  paths: string[]
  active: boolean
}
type History = {
  at: string
  request_id: string
  actor: string
  resource: string
  action: string
  version: number
  decision: keyof typeof outcomes
  trace: string[]
}
type State = {
  version: number
  subjects: Subject[]
  roles: Role[]
  resources: Resource[]
  policies: Policy[]
  delegations: Delegation[]
  history: History[]
}
type Row = State[Tab][number]

const descriptions: Record<Tab, string> = {
  subjects: '사람과 프론티어, 토문에 역할을 부여합니다.',
  roles: '역할별로 구성원과 적용하는 정책을 확인합니다.',
  resources: '서비스가 관리하는 자원과 사용 상태를 확인합니다.',
  policies: '역할이 어떤 자원에서 어떤 일을 할 수 있는지 정합니다.',
  delegations: '다른 주체에게 맡긴 일의 범위와 기한을 관리합니다.',
  history: '요청별 판정과 그 근거를 확인합니다.',
}
const paths: Record<Tab, string> = {
  subjects:
    'M16 21v-2a5 5 0 0 0-5-5H8a5 5 0 0 0-5 5v2 M13.5 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M17 4a4 4 0 0 1 0 7m1 4q4 1 4 6',
  roles: 'M3 5h18v14H3z M11 10a2 2 0 1 1-4 0 2 2 0 0 1 4 0 M6 16q3-6 6 0m3-6h3m-3 4h2',
  resources: 'M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5m-9 5v10M8 4l9 5',
  policies: 'M12 2q4 3 9 3c0 9-1 13-9 17C4 18 3 14 3 5q5 0 9-3z M8 12l3 3 5-6',
  delegations: 'M3 7h17m-5-5 5 5-5 5m6 5H4m5-5-5 5 5 5',
  history: 'M3 4v6h6m-6 0a9 9 0 1 1 1 7m8-10v6l4 2',
}
function Icon({ name }: { name: Tab }) {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden
    >
      <path d={paths[name]} />
    </svg>
  )
}

function time(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.valueOf())
    ? '시간 미확인'
    : date.toLocaleString('ko-KR', { dateStyle: 'medium', timeStyle: 'short' })
}
function dateInput(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.valueOf())) return ''
  return new Date(date.valueOf() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 19)
}

function describe(row: Row): [string, string, string] {
  const active = 'active' in row ? row.active : 'enabled' in row ? row.enabled : false
  const status = active ? '사용 중' : '중지'
  if ('actor' in row)
    return [
      row.actor,
      row.action + ' · ' + row.resource + ' · ' + time(row.at),
      outcomes[row.decision] || '근거 부족',
    ]
  if ('grantor' in row)
    return [
      row.id,
      row.grantor + ' → ' + row.grantee,
      !row.active ? '회수' : Date.parse(row.expires_at) <= Date.now() ? '만료' : '위임 중',
    ]
  if ('role' in row) return [row.action, row.role + ' → ' + row.resource, status]
  if ('service' in row) return [row.id, row.service, status]
  if ('kind' in row) return [row.id, [kinds[row.kind], ...(row.roles || [])].join(' · '), status]
  return [row.id, row.id === 'admin' ? '관리자 역할' : '사용자 지정 역할', '']
}
function Badge({ value }: { value: string }) {
  if (!value) return null
  const tone = ['사용 중', '위임 중', '가능'].includes(value)
    ? 'good'
    : value === '불가능'
      ? 'bad'
      : value === '근거 부족'
        ? 'warn'
        : ''
  return <span className={'badge ' + tone}>{value}</span>
}
function List({ items, empty }: { items: string[]; empty: string }) {
  return items.length ? (
    <ul>
      {items.map((s, i) => (
        <li key={i}>{s}</li>
      ))}
    </ul>
  ) : (
    <p>{empty}</p>
  )
}
function Readout({ row }: { row: History }) {
  return (
    <>
      <dl>
        <dt>요청자</dt>
        <dd>{row.actor}</dd>
        <dt>자원</dt>
        <dd>{row.resource}</dd>
        <dt>행위</dt>
        <dd>{row.action}</dd>
        <dt>판정 시각</dt>
        <dd>{time(row.at)}</dd>
        <dt>정책 버전</dt>
        <dd>{row.version}</dd>
        <dt>요청 ID</dt>
        <dd>{row.request_id}</dd>
      </dl>
      <h3>판정 근거</h3>
      <List items={row.trace || []} empty="기록된 근거가 없습니다." />
      <p>판정은 권한 확인 결과입니다. 실제 실행 여부는 해당 서비스에서 확인하세요.</p>
    </>
  )
}

const idPattern = '[A-Za-z0-9가-힣][A-Za-z0-9가-힣.@_:+\\/\\-]{0,191}'
function Field({
  label,
  name,
  value,
  locked = false,
  email = false,
}: {
  label: string
  name: string
  value?: string
  locked?: boolean
  email?: boolean
}) {
  return (
    <label>
      {label}
      <input
        name={name}
        defaultValue={value}
        required
        readOnly={locked}
        maxLength={192}
        type={email ? 'email' : 'text'}
        pattern={idPattern}
        title="한글·영문이나 숫자로 시작하고 . @ _ : + / - 기호를 사용할 수 있습니다."
      />
    </label>
  )
}
function Choice({
  label,
  name,
  items,
  value,
  locked = false,
}: {
  label: string
  name: string
  items: string[]
  value?: string
  locked?: boolean
}) {
  if (locked)
    return (
      <label>
        {label}
        <input name={name} readOnly value={value} />
      </label>
    )
  return (
    <label>
      {label}
      <select name={name} defaultValue={value || ''} required>
        <option value="" disabled>
          {items.length ? '선택하세요' : '먼저 등록하세요'}
        </option>
        {items.map((id) => (
          <option key={id} value={id}>
            {id}
          </option>
        ))}
      </select>
    </label>
  )
}
function Check({ name, checked, children }: { name: string; checked: boolean; children: ReactNode }) {
  return (
    <label className="check">
      <input name={name} type="checkbox" defaultChecked={checked} />
      {children}
    </label>
  )
}
function SubjectFields({ row, data }: { row?: Subject; data: State }) {
  const [kind, setKind] = useState(row?.kind || 'human')
  return (
    <>
      <label>
        유형
        <select
          disabled={!!row}
          name="kind"
          value={kind}
          onChange={(e) => setKind(e.target.value as Subject['kind'])}
        >
          {Object.entries(kinds).map(([id, name]) => (
            <option key={id} value={id}>
              {name}
            </option>
          ))}
        </select>
      </label>
      <Field
        name="id"
        value={row?.id}
        label={kind === 'human' ? '이메일 주소 (소문자)' : '주체 ID'}
        locked={!!row}
        email={kind === 'human'}
      />
      {kind === 'frontier' ? (
        <p>프론티어는 위임 화면에서 권한을 받습니다.</p>
      ) : (
        <fieldset>
          <legend>부여한 역할</legend>
          {data.roles
            .filter((r) => kind === 'human' || r.id !== 'admin')
            .map((r) => (
              <label key={r.id} className="check">
                <input
                  type="checkbox"
                  name="roles"
                  value={r.id}
                  defaultChecked={row?.roles?.includes(r.id)}
                />
                {r.id}
              </label>
            ))}
        </fieldset>
      )}
      <Check name="active" checked={row?.active ?? true}>
        주체 활성화
      </Check>
      <p>본인의 역할과 상태는 직접 바꿀 수 없습니다. 활성 상태인 사람 관리자 한 명 이상이 필요합니다.</p>
    </>
  )
}
function DelegationFields({ row, data }: { row?: Delegation; data: State }) {
  const ids = (kind: string) => data.subjects.filter((s) => s.active && s.kind === kind).map((s) => s.id)
  const [all, setAll] = useState(!!row && !row.paths?.length)
  return (
    <>
      <Field name="id" label="위임 ID" value={row?.id} locked={!!row} />
      <Choice
        name="grantor"
        label="위임하는 사람"
        value={row?.grantor}
        items={data.subjects
          .filter((s) => s.kind === 'human' && s.active && s.roles?.includes('admin'))
          .map((s) => s.id)}
        locked={!!row}
      />
      <Choice
        name="grantee"
        label="위임받는 프론티어"
        value={row?.grantee}
        items={ids('frontier')}
        locked={!!row}
      />
      <Field name="session" label="위임받는 세션 ID" value={row?.session} locked={!!row} />
      <Choice
        name="resource"
        label="자원"
        value={row?.resource}
        items={data.resources.filter((r) => r.active).map((r) => r.id)}
        locked={!!row}
      />
      <Field name="action" label="행위" value={row?.action} locked={!!row} />
      <label>
        만료 시각 (기기 현지 시간)
        <input
          type="datetime-local"
          required
          name="expires_at"
          step="1"
          readOnly={!!row}
          defaultValue={dateInput(row?.expires_at || '')}
        />
      </label>
      <label className="check">
        <input
          type="checkbox"
          name="all"
          checked={all}
          disabled={!!row}
          onChange={(e) => setAll(e.target.checked)}
        />
        모든 경로에 허용 (파일 제한 없음)
      </label>
      {!all && (
        <label>
          허용한 상대 경로 (한 줄에 하나)
          <textarea name="paths" required readOnly={!!row} rows={3} defaultValue={row?.paths?.join('\n')} />
        </label>
      )}
      <p>본인에게 있는 권한만 위임할 수 있습니다. 다른 관리자의 위임은 회수만 가능합니다.</p>
    </>
  )
}
function Fields({ tab, row, data }: { tab: Tab; row?: Row; data: State }) {
  if (tab === 'subjects') return <SubjectFields row={row as Subject} data={data} />
  if (tab === 'resources') {
    const r = row as Resource | undefined
    return (
      <>
        <Field name="id" label="자원 ID" value={r?.id} locked={!!row} />
        <Field name="service" label="서비스" value={r?.service} locked={!!row} />
        <Check name="active" checked={r?.active ?? true}>
          자원 활성화
        </Check>
      </>
    )
  }
  if (tab === 'roles') {
    const r = row as Role | undefined
    if (!r)
      return (
        <>
          <Field label="역할 ID" name="id" />
          <p>등록 후 주체 화면에서 역할을 부여하세요.</p>
        </>
      )
    return (
      <>
        <h3>구성원</h3>
        <List
          items={data.subjects.filter((s) => s.roles?.includes(r.id)).map((s) => s.id)}
          empty="역할을 부여한 주체가 없습니다."
        />
        <h3>적용 정책</h3>
        <List
          items={data.policies
            .filter((p) => p.role === r.id)
            .map((p) => p.resource + ' · ' + p.action + (p.enabled ? '' : ' (중지)'))}
          empty="이 역할에 연결한 정책이 없습니다."
        />
      </>
    )
  }
  if (tab === 'policies') {
    const p = row as Policy | undefined
    return (
      <>
        <Choice
          label="역할"
          name="role"
          items={data.roles.map((r) => r.id)}
          value={p?.role}
          locked={!!row}
        />
        <Choice
          label="자원"
          name="resource"
          items={data.resources.map((r) => r.id)}
          value={p?.resource}
          locked={!!row}
        />
        <Field name="action" label="행위" value={p?.action} locked={!!row} />
        <Check name="enabled" checked={p?.enabled ?? false}>
          이 행위를 허용하는 정책 사용
        </Check>
        <p>
          본인에게 부여된 역할의 권한은 직접 확대할 수 없습니다. 정책을 사용해도 주체와 자원, 위임 범위는
          요청마다 확인합니다.
        </p>
      </>
    )
  }
  return <DelegationFields data={data} row={row as Delegation} />
}

function edited(tab: Tab, form: FormData, current?: Row): Row {
  const field = (key: string) => String(form.get(key) ?? '').trim()
  const id = field('id'),
    active = form.has('active')
  if (tab === 'roles') return { id }
  if (tab === 'subjects') {
    const kind = (current as Subject | undefined)?.kind || (field('kind') as Subject['kind'])
    return {
      id: kind === 'human' ? id.toLowerCase() : id,
      kind,
      active,
      roles: form.getAll('roles').map(String),
    }
  }
  if (tab === 'resources') return { id, active, service: field('service') }
  if (tab === 'policies')
    return {
      role: field('role'),
      resource: field('resource'),
      action: field('action'),
      enabled: form.has('enabled'),
    }
  if (current) return { ...(current as Delegation), active: false }
  const files = String(form.get('paths') || '')
    .split('\n')
    .filter((v) => v.trim())
  if (!form.has('all') && !files.length)
    throw new Error(
      '허용할 파일을 한 개 이상 입력하세요. 모든 경로에 허용 (파일 제한 없음)하려면 체크하세요.',
    )
  const expires = new Date(field('expires_at'))
  if (!(expires.valueOf() > Date.now())) throw new Error('만료 시각을 현재보다 늦게 설정하세요.')
  return {
    id,
    grantor: field('grantor'),
    grantee: field('grantee'),
    resource: field('resource'),
    action: field('action'),
    session: field('session'),
    expires_at: expires.toISOString(),
    paths: files,
    active: true,
  }
}

async function request(body?: string): Promise<State> {
  const response = await fetch('/api/roleman/state', {
    method: body ? 'PUT' : 'GET',
    body,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    credentials: 'same-origin',
    redirect: 'error',
    mode: 'same-origin',
    cache: 'no-store',
    signal: AbortSignal.timeout(20000),
  })
  if (!response.ok) {
    const messages: Record<number, string> = {
      400: '중복된 ID나 정책, 경로와 입력 형식을 확인하세요.',
      401: '통문에서 다시 로그인하세요.',
      403: body
        ? '변경 권한이 없습니다. 본인 역할과 권한을 확대할 수 없습니다.'
        : '롤맨 관리자만 열 수 있습니다.',
      409: '다른 관리자가 먼저 변경했습니다. 새로고침한 뒤 다시 시도하세요.',
    }
    throw new Error(
      messages[response.status] || '롤맨이 응답하지 않습니다. 새로고침해 반영 여부를 확인하세요.',
    )
  }
  const snapshot = (await response.json()) as State
  if (!Number.isSafeInteger(snapshot?.version) || !tabs.every((key) => Array.isArray(snapshot[key])))
    throw new Error('응답 형식을 확인할 수 없습니다.')
  return snapshot
}

function reason(err: unknown) {
  return err instanceof Error && /^[가-힣]/.test(err.message)
    ? err.message
    : '통문 연결을 확인한 뒤 새로고침하세요. 저장 중이었다면 반영 여부를 확인하세요.'
}

export function Console() {
  const [tab, setTab] = useState<Tab>('subjects')
  const [state, setState] = useState<State>()
  const [index, setIndex] = useState<number | null>(null)
  const [filter, setFilter] = useState('')
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [confirming, setConfirming] = useState(false)
  const [dirty, setDirty] = useState(false)
  const detail = useRef<HTMLElement>(null)
  const list = useRef<HTMLElement>(null)
  function select(i: number | null) {
    setIndex(i)
    setError('')
    setNotice('')
    setConfirming(false)
    setDirty(false)
    if (window.matchMedia('(max-width: 760px)').matches)
      requestAnimationFrame(() => {
        const ref = i === null ? list : detail
        ref.current?.focus({ preventScroll: true })
        ref.current?.scrollIntoView({ block: 'start' })
      })
  }
  function move(i: number | null, t: Tab = tab) {
    if (dirty && !window.confirm('저장하지 않은 변경을 버릴까요?')) return
    if (t !== tab) setFilter('')
    select(i)
    setTab(t)
  }
  async function load() {
    if (dirty && !window.confirm('저장하지 않은 변경을 버리고 다시 불러올까요?')) return
    setBusy(true)
    setState(undefined)
    setNotice('')
    setError('')
    setIndex(null)
    setDirty(false)
    setConfirming(false)
    try {
      setState(await request())
    } catch (err) {
      setError(reason(err))
    } finally {
      setBusy(false)
    }
  }
  useEffect(() => {
    void load()
  }, [])
  const row = index == null ? undefined : state?.[tab][index]
  const description = row ? describe(row) : undefined
  const rows = (state?.[tab] ?? [])
    .map((item, i) => ({ item, i, text: describe(item) }))
    .filter(
      (x) =>
        x.text.join(' ').toLowerCase().includes(filter.trim().toLowerCase()) ||
        ('request_id' in x.item && x.item.request_id.toLowerCase().includes(filter.trim().toLowerCase())),
    )
  const canEdit =
    tab !== 'history' &&
    (!row || (tab !== 'roles' && (tab !== 'delegations' || (row as Delegation).active)))
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!state || index === null || !canEdit || busy) return
    setError('')
    try {
      const next = edited(tab, new FormData(event.currentTarget), row)
      if (!confirming) {
        setConfirming(true)
        return
      }
      const { history, ...body } = state
      const values: Row[] = [...state[tab]]
      values[index < 0 ? values.length : index] = next
      setBusy(true)
      const result = await request(JSON.stringify({ ...body, [tab]: values }))
      setState(result)
      select(null)
      setFilter('')
      setNotice(titles[tab] + ' 변경을 저장했습니다.')
    } catch (err) {
      setError(reason(err))
      setConfirming(false)
    } finally {
      setBusy(false)
    }
  }
  const action = tab === 'delegations' && row ? '위임 회수' : row ? '변경 저장' : titles[tab] + ' 추가'
  return (
    <div className="shell">
      <header>
        <div className="identity">
          <svg width="36" height="36" viewBox="0 0 36 36" aria-hidden>
            <rect fill="currentColor" width="36" height="36" rx="10" />
            <g fill="none" stroke="white" strokeWidth="2.5" strokeLinecap="round">
              <circle cx="13" cy="17" r="5" />
              <path d="M18 17h10m-3 0v5m-4-5v3" />
            </g>
          </svg>
          <strong>RoleMan</strong>
        </div>
        <span className="version">{state && '정책 v' + state.version}</span>
        <button disabled={busy} onClick={() => void load()}>
          새로고침
        </button>
        <a href="/">통문 홈 ↗</a>
      </header>
      <nav aria-label="권한 관리">
        {tabs.map((t) => (
          <button
            key={t}
            disabled={busy}
            aria-current={tab === t ? 'page' : undefined}
            onClick={() => move(null, t)}
          >
            <Icon name={t} />
            {titles[t]}
          </button>
        ))}
      </nav>
      <section className="intro">
        <div>
          <h1>{titles[tab]}</h1>
          <p>{descriptions[tab]}</p>
        </div>
        {tab !== 'history' && state && (
          <button className="primary" disabled={busy || index === -1} onClick={() => move(-1)}>
            ＋ {titles[tab]} 추가
          </button>
        )}
      </section>
      <div role="status">
        {notice && <p className="notice">{notice}</p>}
        {busy && !state && <p>권한 정보를 불러오는 중입니다.</p>}
      </div>
      {error && index === null && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      {state && tab === 'policies' && (
        <details>
          <summary>Tangdown 인가 사안 열람</summary>
          <p>
            이 빌드에 포함한 인가 규칙입니다. 화면에서 바꾸는 역할별 정책은 이 규칙이 확인하는 근거입니다.
          </p>
          <pre>
            {typeof AUTHORIZATION_RULES === 'string'
              ? AUTHORIZATION_RULES
              : '서버에 내장한 화면에서 인가 사안을 확인할 수 있습니다.'}
          </pre>
        </details>
      )}
      {state && (
        <div className={'split ' + (index === null ? 'browsing' : 'editing')}>
          <section className="records" ref={list} tabIndex={-1} aria-label={titles[tab] + ' 목록'}>
            <div className="tools">
              <input
                type="search"
                value={filter}
                aria-label={titles[tab] + ' 검색'}
                placeholder={titles[tab] + ' 검색'}
                onChange={(e) => setFilter(e.target.value)}
              />
              <span>{rows.length}건</span>
            </div>
            {tab === 'history' && <p className="limit">최근 100건까지 표시합니다.</p>}
            <div className="rows">
              {rows.map(({ i, text }) => (
                <button
                  type="button"
                  key={i}
                  aria-pressed={index === i}
                  disabled={busy}
                  onClick={() => i !== index && move(i)}
                >
                  <span className="summary">
                    <b>{text[0]}</b>
                    <small>{text[1]}</small>
                  </span>
                  <Badge value={text[2]} />
                  <span aria-hidden className="arrow">
                    ›
                  </span>
                </button>
              ))}
              {!rows.length && (
                <p className="empty">{filter ? '검색 결과가 없습니다.' : '등록된 항목이 없습니다.'}</p>
              )}
            </div>
          </section>
          <section className="details" ref={detail} tabIndex={-1} aria-label={titles[tab] + ' 상세'}>
            {index === null ? (
              <div className="empty">
                <Icon name={tab} />
                <h2>{titles[tab]} 상세</h2>
                <p>
                  {state[tab].length
                    ? '목록에서 항목을 선택하세요.'
                    : tab === 'history'
                      ? '판정이 남으면 이곳에서 근거를 확인할 수 있습니다.'
                      : '먼저 ' + titles[tab] + ' 항목을 등록하세요.'}
                </p>
              </div>
            ) : (
              <>
                <div className="detailTitle">
                  <h2>{description?.[0] || titles[tab] + ' 추가'}</h2>
                  <Badge value={description?.[2] || ''} />
                  <button disabled={busy} onClick={() => move(null)}>
                    닫기
                  </button>
                </div>
                {tab === 'history' ? (
                  <Readout row={row as History} />
                ) : (
                  <form
                    key={tab + index}
                    autoComplete="off"
                    onSubmit={save}
                    onChange={() => {
                      setDirty(true)
                      setConfirming(false)
                      setError('')
                    }}
                  >
                    <fieldset disabled={busy} className="fields">
                      <Fields tab={tab} row={row} data={state} />
                      {canEdit && (
                        <div className="actions">
                          {confirming && <p>{action} 작업을 적용할까요? 바로 권한에 반영됩니다.</p>}
                          {error && (
                            <p role="alert" className="error">
                              {error}
                            </p>
                          )}
                          <button
                            className="primary"
                            disabled={busy || (!!row && tab !== 'delegations' && !dirty)}
                          >
                            {busy ? '저장 중…' : confirming ? '확인하고 적용' : action}
                          </button>
                          {confirming && (
                            <button type="button" onClick={() => setConfirming(false)}>
                              취소
                            </button>
                          )}
                        </div>
                      )}
                    </fieldset>
                  </form>
                )}
              </>
            )}
          </section>
        </div>
      )}
    </div>
  )
}
