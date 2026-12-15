// Run with Playwright on NODE_PATH and an installed Chrome:
// node scripts/verify_public_recorded_downloads.cjs [--offline]
const {chromium} = require('playwright');
const {createHash} = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');

const base = (process.env.CONFLUENCE_URL || 'https://confluence-snowy-ten.vercel.app').replace(/\/$/, '');
const output = process.env.CONFLUENCE_TEST_DIR || path.join(process.cwd(), 'dashboard/frontend/node_modules/.confluence-e2e/downloads');
const offline = process.argv.includes('--offline');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const median = values => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];

async function main() {
  await fs.mkdir(output, {recursive: true});
  const browser = await chromium.launch({channel: 'chrome', headless: true});
  const context = await browser.newContext({acceptDownloads: true});
  if (offline) await context.route('**/confluence-api-qyvc.onrender.com/**', route => route.abort());
  const manifestResponse = await context.request.get(base + '/recorded-data/manifest.json');
  if (!manifestResponse.ok()) throw new Error('Public manifest unavailable');
  const manifest = await manifestResponse.json();
  const resource = async route => {
    const asset = manifest.resources[route];
    if (!asset) throw new Error('Missing resource: ' + route);
    const response = await context.request.get(base + asset);
    if (!response.ok()) throw new Error('Resource unavailable: ' + route);
    return response.json();
  };
  const traces = await resource('/api/v1/traces/sessions?limit=200');
  const groups = {};
  for (const scope of ['LIVE', 'CISCO_REPLAY', 'DEMO']) {
    groups[scope] = await resource('/api/v2/sessions?limit=200&source_scope=' + scope);
  }
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error' && !offline) errors.push(message.text()); });
  const results = [];
  const listTimes = [];

  async function openList(route) {
    const start = Date.now();
    await page.goto(base + route, {waitUntil: 'domcontentloaded'});
    await page.waitForFunction(() => (document.querySelector('select')?.options.length || 0) > 1, {timeout: 30000});
    listTimes.push(Date.now() - start);
  }
  async function checkSession(session, kind) {
    const sid = session.session_id;
    const reportRoute = kind === 'trace' ? '/api/v1/reports/' + sid : '/api/v2/reports/' + sid;
    const investigation = kind === 'trace'
      ? (await resource(reportRoute)).rca_investigation
      : await resource('/api/v2/sessions/' + sid + '/investigation');
    if (!investigation?.incident_summary) throw new Error('Missing investigation: ' + sid);
    const start = Date.now();
    await page.locator('select').selectOption(sid);
    await page.getByRole('heading', {name: investigation.incident_summary, exact: true}).waitFor({state: 'visible', timeout: 30000});
    const row = {sid, case_ms: Date.now() - start};
    for (const format of ['html', 'pdf']) {
      const route = reportRoute + '/' + format;
      const expected = manifest.reports[route];
      if (!expected) throw new Error('Missing report: ' + route);
      const downloadStart = Date.now();
      const event = page.waitForEvent('download', {timeout: 30000});
      await page.getByRole('button', {name: new RegExp('^' + format + ' report', 'i')}).click();
      const download = await event;
      row[format + '_init_ms'] = Date.now() - downloadStart;
      const filename = path.join(output, (offline ? 'offline-' : 'online-') + sid + '.' + format);
      await download.saveAs(filename);
      const failure = await download.failure();
      if (failure) throw new Error('Download failed: ' + sid + ' ' + format + ': ' + failure);
      const bytes = await fs.readFile(filename);
      const expectedHash = path.basename(expected).split('.')[0];
      if (hash(bytes) !== expectedHash) throw new Error('Wrong report bytes: ' + sid + ' ' + format);
      if (format === 'html' && (!bytes.includes(Buffer.from(sid)) || !bytes.toString().toLowerCase().includes('</html>')))
        throw new Error('Invalid HTML: ' + sid);
      if (format === 'pdf' && (!bytes.subarray(0, 5).equals(Buffer.from('%PDF-')) || !bytes.subarray(-2048).includes(Buffer.from('%%EOF'))))
        throw new Error('Invalid PDF: ' + sid);
    }
    results.push(row);
  }
  try {
    await openList('/calltrace');
    for (const session of traces) await checkSession(session, 'trace');
    await openList('/netwatch');
    for (const [scope, label] of [['LIVE', 'Live'], ['CISCO_REPLAY', 'Cisco replay'], ['DEMO', 'Demo']]) {
      await page.getByRole('tab', {name: new RegExp('^' + label, 'i')}).click();
      const first = groups[scope][0]?.session_id;
      await page.locator('select').locator('option[value="' + first + '"]').waitFor({state: 'attached', timeout: 30000});
      for (const session of groups[scope]) await checkSession(session, 'netwatch');
    }
    // Revisit a previously loaded case to measure the in-memory/browser cache.
    const repeatStart = Date.now();
    await page.locator('select').selectOption(groups.DEMO[0].session_id);
    const repeatInv = await resource('/api/v2/sessions/' + groups.DEMO[0].session_id + '/investigation');
    await page.getByRole('heading', {name: repeatInv.incident_summary, exact: true}).waitFor({state: 'visible'});
    const summary = {offline, sessions: results.length, html: results.length, pdf: results.length,
      list_ms: listTimes, median_case_ms: median(results.map(x => x.case_ms)),
      median_html_init_ms: median(results.map(x => x.html_init_ms)), median_pdf_init_ms: median(results.map(x => x.pdf_init_ms)),
      repeat_case_ms: Date.now() - repeatStart, console_errors: errors};
    await fs.writeFile(path.join(output, (offline ? 'offline' : 'online') + '-results.json'), JSON.stringify({summary, results}, null, 2));
    console.log(JSON.stringify(summary));
    if (errors.length) throw new Error('Browser console errors: ' + errors.join('; '));
  } finally { await browser.close(); }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
