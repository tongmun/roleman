import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { build, transform } from 'esbuild'

// Use the page and component emitted by the same yongl gen as the Go server.
// Stage them beside this package's locked React dependencies for the offline build.
const artifacts = resolve(process.argv[2] ?? '../../../../../../artifacts')
const htmlTarget = resolve(artifacts, 'backend/pkg/iam/ui.html')
const src = resolve(artifacts, 'frontend/cli/src')
if (!readFileSync(resolve(artifacts, 'backend/pkg/iam/ui.go'), 'utf8').includes('//go:embed ui.html')) {
  throw Error('RoleMan 생성 폴더를 지정하세요.')
}
const cache = 'node_modules/.cache/ui/src'
for (const file of ['pages/RolemanPage.tsx', 'components/console.tsx']) {
  mkdirSync(resolve(cache, file, '..'), { recursive: true })
  copyFileSync(resolve(src, file), resolve(cache, file))
}
execFileSync('tsc', ['--noEmit'], { stdio: 'inherit' })
const { outputFiles } = await build({
  stdin: {
    contents:
      "import {createRoot} from 'react-dom/client'; import {RolemanPage} from './node_modules/.cache/ui/src/pages/RolemanPage';createRoot(document.getElementById('root')).render(<RolemanPage/>);",
    loader: 'tsx',
    resolveDir: process.cwd(),
  },
  bundle: true,
  jsx: 'automatic',
  minify: true,
  write: false,
  charset: 'utf8',
  define: {
    'process.env.NODE_ENV': '"production"',
    AUTHORIZATION_RULES: JSON.stringify(readFileSync('../../../../services/decision/Authorize.md', 'utf8')),
  },
})
const css = await transform(readFileSync('style.css', 'utf8'), {
  loader: 'css',
  minify: true,
  charset: 'utf8',
})
const licenses = ['react', 'react-dom', 'scheduler'].map((pkg) =>
  readFileSync('node_modules/' + pkg + '/LICENSE', 'utf8'),
)
const script = outputFiles[0].text + '\n/*!\n' + [...new Set(licenses)].join('\n') + '\n*/'
if (/<\/script/i.test(script) || /<\/style/i.test(css.code)) throw Error('invalid inline asset')
const html =
  '<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>롤맨 · 역할과 권한 관리</title>' +
  '<link rel="icon" type="image/png" href="data:image/png;base64,{{TONGMUN_FAVICON}}"><style>/*TONGMUN_UI*/' +
  css.code +
  '</style></head><body><header class="shell top">{{TONGMUN_HOME}}<span class="tm-muted">RoleMan</span></header><div id="root"></div><script>' +
  script +
  '</script></body></html>\n'
writeFileSync(htmlTarget, html)
writeFileSync('../ui.html', html)
