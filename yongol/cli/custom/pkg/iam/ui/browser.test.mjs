import { test } from 'node:test'
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { createHash } from 'node:crypto'
// The browser must receive the same shared header and CSS as the Go server.
const render = resolve('node_modules/.cache/ui/render.go')
mkdirSync(resolve(render, '..'), { recursive: true })
writeFileSync(render, `package main
import ("io"; "os"; "github.com/tongmun/tongmun/go/pkg/ui")
func main() {
  page, err := io.ReadAll(os.Stdin)
  if err != nil { panic(err) }
  io.WriteString(os.Stdout, ui.Render(string(page)))
}
`)
const html = execFileSync('go', ['run', render], {
  cwd: '../../..', input: readFileSync('../ui.html'), encoding: 'utf8', maxBuffer: 8 << 20,
})
function digest(tag) {
  return (
    "'sha256-" +
    createHash('sha256')
      .update(html.slice(html.indexOf('<' + tag + '>') + tag.length + 2).split('</' + tag + '>')[0])
      .digest('base64') +
    "'"
  )
}
const csp =
  "default-src 'none'; script-src " +
  digest('script') +
  '; style-src ' +
  digest('style') +
  "; img-src data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
const snapshot = {
  version: 2,
  subjects: [
    { id: 'person@example.org', kind: 'human', roles: ['admin', 'editor'], active: true },
    { id: 'assistant', kind: 'frontier', roles: [], active: true },
    { id: 'pushman', kind: 'tomun', roles: ['editor'], active: true },
  ],
  roles: [{ id: 'admin' }, { id: 'editor' }],
  resources: [{ id: 'manual', service: 'pushman', active: true }],
  policies: [{ role: 'editor', resource: 'manual', action: 'repo.read', enabled: true }],
  delegations: [],
  history: ['allow', 'deny', 'insufficient'].map((decision, i) => ({
    actor: 'assistant',
    version: 2,
    request_id: 'req-' + i,
    at: '2026-12-25T10:00:00Z',
    resource: 'manual',
    action: 'repo.read',
    decision,
    trace: ['위임 기간 확인', '<b>근거 문자열</b>'],
  })),
}
for (const width of [320, 390, 1280, 1440])
  test('권한 관리 ' + width + 'px', async (t) => {
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM })
    t.after(() => browser.close())
    const page = await browser.newPage({ viewport: { width, height: 880 } })
    page.setDefaultTimeout(3500)
    const errors = []
    page.on('pageerror', (err) => errors.push(err.message))
    page.on('console', (msg) => {
      if (msg.text().includes('Content Security Policy')) errors.push(msg.text())
    })
    const url = 'https://roleman.test'
    let data = structuredClone(snapshot),
      failure = 0,
      calls = 0
    await page.route('**/*', async (route) => {
      const req = route.request()
      if (req.url() === url + '/' && req.method() === 'GET')
        return route.fulfill({ contentType: 'text/html', body: '<main>Home</main>' })
      if (req.url() === url + '/roleman/')
        return route.fulfill({
          contentType: 'text/html; charset=utf-8',
          headers: { 'Content-Security-Policy': csp },
          body: html,
        })
      if (req.url() !== url + '/api/roleman/state') {
        errors.push(req.url())
        return route.abort()
      }
      if (failure) return route.fulfill({ status: failure })
      if (req.method() === 'PUT') {
        calls++
        const body = req.postDataJSON()
        assert.equal(body.version, data.version)
        assert.equal(body.history, undefined)
        data = { ...body, version: data.version + 1, history: snapshot.history }
      }
      return route.fulfill({ json: data })
    })
    const click = (name) => page.getByRole('button', { name, exact: true }).click()
    const nav = (name) => page.locator('nav').getByText(name, { exact: true }).click()
    const input = (name, value) => page.locator('[name="' + name + '"]').fill(value)
    const choose = (name, id) => page.locator('select[name="' + name + '"]').selectOption(id)
    async function submit() {
      const n = calls
      await page.locator('.actions .primary').click()
      assert.equal(calls, n)
      await click('확인하고 적용')
      await page.locator('.notice').waitFor()
      assert.equal(calls, n + 1)
    }
    async function check(label) {
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
      if (process.env.SHOTS)
        await page.screenshot({ path: process.env.SHOTS + '/' + label + width + '.png', fullPage: true })
    }
    await page.goto(url + '/roleman/')
    assert.equal(await page.getByRole('link', { name: '통문 홈' }).getAttribute('href'), '/')
    await page.getByText('person@example.org').waitFor()
    await check('main')
    await page.getByText('person@example.org').click()
    await check('account')
    await click('닫기')
    await nav('역할')
    await click('＋ 역할 추가')
    await input('id', 'reviewer')
    await submit()
    assert.equal(data.roles.at(-1).id, 'reviewer')
    await nav('주체')
    await click('＋ 주체 추가')
    await input('id', 'reviewer@example.org')
    await page.getByLabel('reviewer', { exact: true }).check()
    await submit()
    assert.deepEqual(data.subjects.at(-1).roles, ['reviewer'])
    await nav('자원')
    await click('＋ 자원 추가')
    await input('id', 'guide')
    await input('service', 'pushman')
    await submit()
    assert.equal(data.resources.at(-1).id, 'guide')
    await nav('정책')
    await page.getByText('Tangdown 인가 사안 열람').click()
    await page.locator('pre').filter({ hasText: '## tangdown:사안' }).waitFor()
    await page.getByText('Tangdown 인가 사안 열람').click()
    await click('＋ 정책 추가')
    await choose('role', 'reviewer')
    await choose('resource', 'manual')
    await input('action', 'repo.read')
    await page.getByLabel('이 행위를 허용하는 정책 사용').check()
    await submit()
    assert.equal(data.policies.at(-1).enabled, true)
    await nav('위임')
    await click('＋ 위임 추가')
    await input('id', 'docs-only')
    await choose('grantor', 'person@example.org')
    await choose('grantee', 'assistant')
    await input('session', 'session-1')
    await choose('resource', 'manual')
    await input('action', 'repo.read')
    await input('expires_at', '2099-12-25T12:00')
    await input('paths', 'docs/guide.md')
    await check('delegation')
    await submit()
    assert.deepEqual(data.delegations[0].paths, ['docs/guide.md'])
    await page.getByText('docs-only').click()
    await submit()
    assert.equal(data.delegations[0].active, false)
    await nav('판정 이력')
    await page.getByText('근거 부족', { exact: true }).click()
    await page.getByText('<b>근거 문자열</b>').waitFor()
    await check('history')
    await click('닫기')
    await nav('역할')
    await click('＋ 역할 추가')
    await input('id', 'helper')
    failure = 409
    await page.locator('.actions .primary').click()
    await click('확인하고 적용')
    await page.getByText(/다른 관리자/).waitFor()
    assert.equal(calls, 6)
    failure = 403
    await page.reload()
    await page.getByRole('alert').waitFor()
    assert.equal(await page.getByText('person@example.org').count(), 0)
    await page.getByRole('link', { name: '통문 홈' }).click()
    await page.waitForURL(url + '/')
    assert.deepEqual(errors, [])
  })
