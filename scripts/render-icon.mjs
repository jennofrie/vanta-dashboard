// Renders build/icon.png (1024²) from the same CSS as the in-app brand mark, so the app icon
// matches the UI exactly. Run: node scripts/render-icon.mjs (needs Playwright's Chromium).
import { chromium } from 'playwright'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

const font = readFileSync(resolve('node_modules/@fontsource/space-grotesk/files/space-grotesk-latin-700-normal.woff2')).toString('base64')
// Brand mark scaled ×27.5 from 30px; 100px safe margin per the macOS icon grid.
const html = `<!doctype html><html><head><style>
@font-face{font-family:SG;src:url(data:font/woff2;base64,${font}) format('woff2');font-weight:700}
html,body{margin:0;width:1024px;height:1024px;background:transparent}
.m{position:absolute;left:100px;top:100px;width:824px;height:824px;border-radius:185px;
  background:conic-gradient(from 210deg, oklch(0.88 0.22 135), oklch(0.6 0.18 200), oklch(0.88 0.22 135));
  display:grid;place-items:center;box-shadow:0 0 0 27px oklch(0.45 0.05 250) inset}
.m::after{content:"";position:absolute;inset:165px;background:oklch(0.155 0.012 250);border-radius:110px}
.m span{position:relative;z-index:1;font:700 358px/1 SG;color:oklch(0.88 0.22 135);transform:translateY(-6px)}
</style></head><body><div class="m"><span>V</span></div></body></html>`

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1024, height: 1024 }, deviceScaleFactor: 1 })
await page.setContent(html)
await page.evaluate(() => document.fonts.ready)
await page.screenshot({ path: 'build/icon.png', omitBackground: true })
await browser.close()
console.log('wrote build/icon.png')
