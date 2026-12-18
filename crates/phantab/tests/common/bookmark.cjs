// Driven by verification.rs. Only the proxies and the expired link are synthetic.
// Chrome follows Phantab's actual Location and pairs with the temporary service.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const { join } = require('node:path');

const [dir, old, live] = process.argv.slice(2);
const code = readFileSync(0, 'utf8');
const bookmark = 'http://old.test:8490/view';
const destination = 'https://mypc.test:8490/view';
const fragment = 'expired-test-handoff';
let linked = false;

function proxy(port) {
  return (req, res) => {
    assert(!req.url.includes(fragment));
    if (port === old) {
      assert(!req.headers.cookie && !req.headers.authorization);
    } else if (req.url === '/viewer' && req.headers.authorization === 'Bearer ' + fragment) {
      linked = true;
    }
    const upstream = http.request({
      host: '127.0.0.1', port, method: req.method, path: req.url,
      headers: { ...req.headers, 'tailscale-user-login': 'owner@example.test' },
    }, reply => {
      res.writeHead(reply.statusCode, reply.headers);
      reply.pipe(res);
    });
    upstream.on('error', () => res.destroy());
    res.on('close', () => upstream.destroy());
    req.pipe(upstream);
  };
}

async function listen(server) {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return server.address().port;
}

async function run() {
  const key = join(dir, 'test.key'), cert = join(dir, 'test.crt');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=mypc.test', '-keyout', key, '-out', cert], { stdio: 'pipe' });
  const source = http.createServer(proxy(old));
  const target = https.createServer({ key: readFileSync(key), cert: readFileSync(cert) }, proxy(live));
  let browser;
  try {
    const from = await listen(source), to = await listen(target);
    browser = await chromium.launch({
      executablePath: process.env.PHANTAB_TEST_CHROME,
      args: ['--no-proxy-server', '--host-resolver-rules=MAP old.test:8490 127.0.0.1:' + from +
        ', MAP mypc.test:8490 127.0.0.1:' + to],
    });
    const page = await browser.newPage({ ignoreHTTPSErrors: true });
    page.setDefaultTimeout(10000);
    await page.goto(bookmark + '#' + fragment);
    await page.locator('#code').waitFor();
    assert(linked);
    assert.equal(page.url(), destination);
    assert.equal(await page.locator('#active canvas').count(), 0);
    await page.goto(bookmark);
    await page.fill('#code', code);
    await page.click('#pair button');
    await page.locator('#active canvas').waitFor();
    for (const width of [1280, 390]) {
      await page.setViewportSize({ width, height: 850 });
      const response = await page.goto(bookmark);
      assert.equal(response.request().redirectedFrom().url(), bookmark);
      assert.equal(page.url(), destination);
      await page.locator('#empty').waitFor();
      await page.locator('#active canvas').waitFor();
      assert(await page.evaluate(() => !document.cookie && document.documentElement.scrollWidth <= innerWidth));
    }
  } finally {
    await browser?.close();
    source.close();
    target.close();
  }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
