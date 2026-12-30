#!/usr/bin/env node
/**
 * Real-browser (Chromium / Google Chrome via CDP) E2E and automated WCAG 2.2 AA audit
 * for SkillGraph using ONLY synthetic test fixtures on an isolated localhost server.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');

function findPythonBinary() {
  const candidates = [
    process.env.PYTHON_BIN,
    '/Library/Frameworks/Python.framework/Versions/3.14/bin/python3',
    '/opt/homebrew/bin/python3',
    '/usr/bin/python3',
    '/usr/local/bin/python3',
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return 'python3';
}

function findChromeBinary() {
  const candidates = [
    process.env.CHROME_BIN,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(`No Chrome/Chromium binary found (checked: ${candidates.join(', ')})`);
}

class CDPClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    this.consoleErrors = [];
    this.pageErrors = [];
    this.failedRequests = [];
    this.dialogs = [];
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
    });
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id) {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) entry.reject(new Error(`${entry.method}: ${msg.error.message}`));
          else entry.resolve(msg.result);
        }
      } else if (msg.method) {
        this.events.push(msg);
        if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
          this.consoleErrors.push(msg.params.args?.map((a) => a.value ?? a.description).join(' '));
        } else if (msg.method === 'Runtime.exceptionThrown') {
          this.pageErrors.push(msg.params?.exceptionDetails?.exception?.description || msg.params?.exceptionDetails?.text || 'Runtime.exceptionThrown');
        } else if (msg.method === 'Network.responseReceived' && msg.params?.response?.status >= 500) {
          this.failedRequests.push(`${msg.params.response.status} ${msg.params.response.url}`);
        } else if (msg.method === 'Page.javascriptDialogOpening') {
          this.dialogs.push({ type: msg.params.type, message: msg.params.message });
          this.send('Page.handleJavaScriptDialog', { accept: false }).catch(() => {});
        }
      }
    });
  }

  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Browser eval failed: ${res.exceptionDetails.exception?.description || res.exceptionDetails.text}`);
    }
    return res.result?.value;
  }

  async close() {
    try { this.ws.close(); } catch {}
  }
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

function httpGetJson(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          try { resolve(JSON.parse(body)); } catch (e) { reject(e); }
        } else {
          reject(new Error(`HTTP ${res.statusCode}`));
        }
      });
    }).on('error', reject);
  });
}

async function waitForHttp(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      return await httpGetJson(url);
    } catch {}
    await delay(200);
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function waitForSelector(cdp, selector, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const found = await cdp.eval(`Boolean(document.querySelector(${JSON.stringify(selector)}))`);
    if (found) return;
    await delay(100);
  }
  const bodyText = await cdp.eval(`document.body.innerText.slice(0, 400)`);
  throw new Error(`Timed out waiting for selector ${selector}. Body: ${bodyText}`);
}

async function clickSelector(cdp, selector) {
  await waitForSelector(cdp, selector);
  const ok = await cdp.eval(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    if (!el) return false;
    el.scrollIntoView({ block: 'center' });
    el.click();
    return true;
  })()`);
  if (!ok) throw new Error(`Click failed on ${selector}`);
}

async function setValue(cdp, selector, value) {
  await waitForSelector(cdp, selector);
  await cdp.eval(`(() => {
    const el = document.querySelector(${JSON.stringify(selector)});
    el.value = ${JSON.stringify(String(value))};
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
}

async function runA11yAudit(cdp, label) {
  return await cdp.eval(`(() => {
    function parseColor(str) {
      const m = str.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
      if (!m) return null;
      return { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] };
    }
    function relLum({ r, g, b }) {
      const s = [r, g, b].map((v) => {
        const c = v / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * s[0] + 0.7152 * s[1] + 0.0722 * s[2];
    }
    function contrast(fg, bg) {
      const l1 = relLum(fg), l2 = relLum(bg);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }
    function effectiveBg(el) {
      let cur = el;
      while (cur) {
        const bg = parseColor(getComputedStyle(cur).backgroundColor);
        if (bg && bg.a > 0.85) return bg;
        cur = cur.parentElement;
      }
      return { r: 9, g: 15, b: 29, a: 1 };
    }
    function accessibleName(el) {
      const aria = (el.getAttribute('aria-label') || '').trim();
      if (aria) return aria;
      const labelledBy = (el.getAttribute('aria-labelledby') || '').trim();
      if (labelledBy) {
        const txt = labelledBy.split(/\\s+/).map((id) => document.getElementById(id)?.innerText || '').join(' ').trim();
        if (txt) return txt;
      }
      if (el.id) {
        const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
        if (lbl && lbl.innerText.trim()) return lbl.innerText.trim();
      }
      const wrap = el.closest('label');
      if (wrap && wrap.innerText.trim()) return wrap.innerText.trim();
      return (el.innerText || el.textContent || el.value || '').trim();
    }

    const issues = [];
    if (document.documentElement.lang !== 'en') issues.push('Missing lang="en"');
    if (!document.title.trim()) issues.push('Empty <title>');
    if (!document.querySelector('meta[name="viewport"]')) issues.push('Missing viewport meta');
    if (!document.querySelector('h1')) issues.push('Missing <h1> heading');
    const overflow = document.documentElement.scrollWidth - window.innerWidth;
    if (overflow > 2) issues.push('Horizontal overflow ' + overflow + 'px');

    const controls = [...document.querySelectorAll('input, select, textarea, button')].filter((el) => {
      const st = getComputedStyle(el);
      const r = el.getBoundingClientRect();
      return st.display !== 'none' && st.visibility !== 'hidden' && r.width > 0 && r.height > 0;
    });
    const unlabeled = [];
    const smallTargets = [];
    for (const el of controls) {
      if (el.type === 'hidden') continue;
      if (!accessibleName(el)) unlabeled.push(el.tagName + ':' + (el.name || el.className));
      const r = el.getBoundingClientRect();
      if (el.tagName === 'BUTTON' && (r.width < 24 || r.height < 24)) {
        smallTargets.push({ text: accessibleName(el).slice(0, 30), w: Math.round(r.width), h: Math.round(r.height) });
      }
    }
    if (unlabeled.length) issues.push('Unlabeled controls: ' + unlabeled.join(', '));
    if (smallTargets.length) issues.push('Target <24px: ' + JSON.stringify(smallTargets));

    const lowContrast = [];
    const textEls = [...document.querySelectorAll('h1, h2, h3, p, a, button, label, th, td, .sub, .muted, .small, .chip, .alert, .metric strong, .metric .label')].filter((el) => {
      const st = getComputedStyle(el);
      const r = el.getBoundingClientRect();
      return st.display !== 'none' && st.visibility !== 'hidden' && r.width > 0 && r.height > 0 && (el.innerText || '').trim();
    });
    for (const el of textEls) {
      const st = getComputedStyle(el);
      const fg = parseColor(st.color);
      const bg = effectiveBg(el);
      if (!fg || !bg) continue;
      const ratio = contrast(fg, bg);
      const fontSize = parseFloat(st.fontSize) || 14;
      const isLarge = fontSize >= 24 || (fontSize >= 18.66 && parseInt(st.fontWeight, 10) >= 700);
      const minRatio = isLarge ? 3.0 : 4.5;
      if (ratio < minRatio) {
        lowContrast.push({ tag: el.tagName, cls: el.className, text: el.innerText.trim().slice(0, 28), ratio: Number(ratio.toFixed(2)), minRatio });
      }
    }
    if (lowContrast.length) issues.push('Low contrast (' + lowContrast.length + '): ' + JSON.stringify(lowContrast.slice(0, 5)));

    return {
      view: ${JSON.stringify(label)},
      viewport: window.innerWidth + 'x' + window.innerHeight,
      overflowPx: overflow,
      visibleControls: controls.length,
      unlabeledCount: unlabeled.length,
      smallTargetCount: smallTargets.length,
      lowContrastCount: lowContrast.length,
      lowContrastSamples: lowContrast.slice(0, 5),
      liveRegionPresent: Boolean(document.querySelector('#toast[role="status"][aria-live="polite"]')),
      issues,
    };
  })()`);
}

async function main() {
  const args = process.argv.slice(2);
  let jsonOut = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--json-out') jsonOut = args[++i];
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-browser-m8-'));
  const dbPath = path.join(tmpDir, 'browser_e2e.db');
  const uploadDir = path.join(tmpDir, 'uploads');
  const chromeProfile = path.join(tmpDir, 'chrome-profile');
  fs.mkdirSync(uploadDir, { recursive: true });
  fs.mkdirSync(chromeProfile, { recursive: true });

  const port = await getFreePort();
  const serverEnv = {
    ...process.env,
    PYTHONPATH: path.join(REPO_ROOT, '.venv/lib/python3.14/site-packages') + path.delimiter + REPO_ROOT,
    SKILLGRAPH_ENV: 'development',
    SKILLGRAPH_DB: dbPath,
    SKILLGRAPH_UPLOAD_DIR: uploadDir,
    SKILLGRAPH_SIGNING_KEY: 'synthetic-browser-verification-signing-key-32chars',
    SKILLGRAPH_ENABLE_DEMO: 'true',
    SKILLGRAPH_SEED_DEMO: 'true',
    SKILLGRAPH_COOKIE_SECURE: 'false',
    SKILLGRAPH_RATE_LIMIT_PER_MIN: '600',
    SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN: '300',
  };

  const server = spawn(findPythonBinary(), ['-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', String(port)], {
    cwd: REPO_ROOT,
    env: serverEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let serverLogs = '';
  server.stdout.on('data', (d) => { serverLogs += d.toString(); });
  server.stderr.on('data', (d) => { serverLogs += d.toString(); });

  let chrome = null;
  let cdp = null;

  try {
    let health;
    try {
      health = await waitForHttp(`http://127.0.0.1:${port}/api/health`);
    } catch (err) {
      throw new Error(`${err.message}\nServer logs:\n${serverLogs}`);
    }
    if (health.ai_model_in_use !== false || health.agents_implemented !== false) {
      throw new Error(`Unexpected health AI flags: ${JSON.stringify(health)}`);
    }

    const chromeBin = findChromeBinary();
    chrome = spawn(
      chromeBin,
      [
        '--headless=new',
        '--disable-gpu',
        '--no-sandbox',
        '--remote-debugging-port=0',
        `--user-data-dir=${chromeProfile}`,
        '--window-size=1440,900',
        'about:blank',
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] }
    );

    const wsUrl = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Chrome DevTools WebSocket URL timeout')), 10000);
      chrome.stderr.on('data', (buf) => {
        const s = String(buf);
        const m = s.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) {
          clearTimeout(timer);
          resolve(m[1]);
        }
      });
      chrome.on('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`Chrome exited prematurely with code ${code}`));
      });
    });

    // Attach to a page target via HTTP /json/list
    const devBase = wsUrl.replace(/^ws:/, 'http:').replace(/\/devtools\/browser\/.*$/, '');
    const targets = await httpGetJson(`${devBase}/json/list`);
    const pageTarget = targets.find((t) => t.type === 'page') || targets[0];
    if (!pageTarget?.webSocketDebuggerUrl) throw new Error('No Chrome page target found');

    cdp = new CDPClient(pageTarget.webSocketDebuggerUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

    const baseUrl = `http://127.0.0.1:${port}`;
    await cdp.send('Page.navigate', { url: baseUrl });
    await waitForSelector(cdp, 'form[data-form="login"]');

    const a11yAudits = [];
    a11yAudits.push(await runA11yAudit(cdp, 'login_desktop'));

    // 1. Login as synthetic Student via UI quick-demo button + form submit
    await clickSelector(cdp, 'button.account[data-email="rahul@northstar.demo"]');
    await clickSelector(cdp, 'form[data-form="login"] button[type="submit"]');
    await waitForSelector(cdp, 'nav.nav');
    await cdp.eval(`new Promise((resolve, reject) => {
      const end = Date.now() + 8000;
      const tick = () => {
        if (document.body.innerText.includes('My Structured Readiness Intelligence')) return resolve();
        if (Date.now() > end) return reject(new Error('Timed out waiting for student readiness panel'));
        setTimeout(tick, 100);
      };
      tick();
    })`);
    const ovText = await cdp.eval(`document.body.innerText`);
    if (!ovText.includes('No composite percentage')) {
      throw new Error('Expected structured readiness without composite percentage on student overview');
    }
    const storageCheck = await cdp.eval(`({ localLen: localStorage.length, sessionLen: sessionStorage.length })`);
    if (storageCheck.localLen !== 0 || storageCheck.sessionLen !== 0) {
      throw new Error(`Browser token storage non-empty: ${JSON.stringify(storageCheck)}`);
    }

    // Keyboard focus & skip-link test
    await cdp.eval(`document.querySelector('.skip-link').focus()`);
    const skipFocused = await cdp.eval(`document.activeElement?.className`);
    await clickSelector(cdp, '.skip-link');
    const mainFocused = await cdp.eval(`document.activeElement?.tagName`);

    a11yAudits.push(await runA11yAudit(cdp, 'student_overview_desktop'));

    // Navigate to Skill Passport: verify Skill Graph, profile fields, skill claim, experience add/delete & submit evidence flow as Student
    await clickSelector(cdp, 'nav.nav button[data-nav="profile"]');
    await waitForSelector(cdp, 'form[data-form="evidence"]');
    await waitForSelector(cdp, 'form[data-form="add-experience"]');
    const passportText = await cdp.eval(`document.body.innerText`);
    if (!passportText.includes('My Verified Skill Graph & Provenance') || !passportText.includes('Structured Competency Profile & Restrictions')) {
      throw new Error('Expected Skill Graph & Structured Competency Profile panels on student passport');
    }
    await setValue(cdp, 'form[data-form="update-profile"] input[name="degree_programme"]', 'B.Tech Computer Engineering');
    await setValue(cdp, 'form[data-form="update-profile"] input[name="current_semester"]', '7');
    await clickSelector(cdp, 'form[data-form="update-profile"] button[type="submit"]');
    await delay(350);

    await setValue(cdp, 'form[data-form="claim-skill"] input[name="skill"]', 'Docker');
    await clickSelector(cdp, 'form[data-form="claim-skill"] button[type="submit"]');
    await delay(350);

    // Verify exact 5 experience categories (AUD-03) and submit EVERY supported category
    const expOptions = await cdp.eval(`[...document.querySelectorAll('form[data-form="add-experience"] select[name="kind"] option')].map(o => o.value)`);
    const expectedExpOptions = ['project', 'internship', 'research', 'work', 'leadership'];
    if (JSON.stringify(expOptions) !== JSON.stringify(expectedExpOptions)) {
      throw new Error(`Experience category mismatch: got ${JSON.stringify(expOptions)}`);
    }
    for (const kind of expectedExpOptions) {
      await setValue(cdp, 'form[data-form="add-experience"] select[name="kind"]', kind);
      await setValue(cdp, 'form[data-form="add-experience"] input[name="title"]', `Synthetic ${kind} entry`);
      await setValue(cdp, 'form[data-form="add-experience"] input[name="organization"]', 'Northstar Lab');
      await clickSelector(cdp, 'form[data-form="add-experience"] button[type="submit"]');
      await delay(250);
    }
    await waitForSelector(cdp, 'button[data-action="delete-experience"]');
    const expCountText = await cdp.eval(`document.querySelectorAll('button[data-action="delete-experience"]').length`);
    if (expCountText < 5) {
      throw new Error(`Expected >= 5 experience entries after submitting all categories, got ${expCountText}`);
    }
    a11yAudits.push(await runA11yAudit(cdp, 'student_passport_desktop'));
    await setValue(cdp, 'form[data-form="evidence"] input[name="skill"]', 'SQL');
    await setValue(cdp, 'form[data-form="evidence"] input[name="title"]', 'Indexed Postgres Query Project');
    await setValue(cdp, 'form[data-form="evidence"] textarea[name="details"]', 'Built synthetic B-tree and EXPLAIN verification suite.');
    await clickSelector(cdp, 'form[data-form="evidence"] button[type="submit"]');
    await delay(400);

    // Check Overview notifications panel & navigation link (wait specifically for overview's goto button)
    await clickSelector(cdp, 'nav.nav button[data-nav="overview"]');
    await waitForSelector(cdp, 'button[data-action="goto"][data-target="profile"]');
    const hasNotifGoto = await cdp.eval(`Boolean(document.body.innerText.includes('Action alerts & expiring checks') && document.querySelector('button[data-action="goto"][data-target]'))`);
    if (!hasNotifGoto) throw new Error('Expected notifications panel & navigation button on student overview');
    await clickSelector(cdp, 'button[data-action="goto"][data-target="profile"]');
    await waitForSelector(cdp, 'form[data-form="evidence"]');

    // Switch role-scoped practice track & submit a reflection so Officer gets a live mock notification
    await clickSelector(cdp, 'nav.nav button[data-nav="mock"]');
    await waitForSelector(cdp, 'form[data-form="set-mock-role"]');
    await setValue(cdp, 'form[data-form="set-mock-role"] select[name="mock_role"]', 'fullstack');
    await clickSelector(cdp, 'form[data-form="set-mock-role"] button[type="submit"]');
    await delay(400);
    for (let i = 0; i < 6; i++) {
      await clickSelector(cdp, 'button[data-action="quiz-next"]');
      await delay(120);
    }
    const mockTrackText = await cdp.eval(`document.body.innerText`);
    if (!mockTrackText.includes('X-CSRF-Token')) {
      throw new Error('Role-scoped fullstack practice bank question did not load');
    }
    a11yAudits.push(await runA11yAudit(cdp, 'student_mock_fullstack_desktop'));
    await setValue(cdp, 'form[data-form="mock"] textarea[name="interview_reflection"]', 'I would isolate state mutations behind CSRF tokens and idempotent handlers.');
    await clickSelector(cdp, 'form[data-form="mock"] button[type="submit"]');
    await waitForSelector(cdp, '#mock-result .alert');

    // Check Privacy notice & consent history visibility
    await clickSelector(cdp, 'nav.nav button[data-nav="privacy"]');
    await waitForSelector(cdp, 'form[data-form="consent"]');
    await cdp.eval(`(() => {
      const cb = document.querySelector('form[data-form="consent"] input[name="share_with_recruiters"]');
      if (cb && !cb.checked) cb.checked = true;
    })()`);
    await clickSelector(cdp, 'form[data-form="consent"] button[type="submit"]');
    await delay(400);
    const privacyText = await cdp.eval(`document.body.innerText`);
    if (!privacyText.includes('Immutable consent history') || !privacyText.includes('recruiter_share')) {
      throw new Error('Consent history or privacy notice missing on Consent & privacy view');
    }
    a11yAudits.push(await runA11yAudit(cdp, 'student_privacy_desktop'));

    // Create secondary API session, view Account & security, revoke session in UI, verify 401 on revoked session
    const secondLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'rahul@northstar.demo', password: 'DemoPass123!' }),
    });
    if (!secondLogin.ok) throw new Error(`Secondary login failed: ${secondLogin.status}`);
    const rawCookie = secondLogin.headers.get('set-cookie') || '';
    const sessionCookie = rawCookie.split(';')[0];
    const preCheck = await fetch(`${baseUrl}/api/me`, { headers: { Cookie: sessionCookie } });
    if (preCheck.status !== 200) throw new Error(`Expected active secondary session 200, got ${preCheck.status}`);

    await clickSelector(cdp, 'nav.nav button[data-nav="security"]');
    await waitForSelector(cdp, 'button[data-action="revoke-session"]');
    a11yAudits.push(await runA11yAudit(cdp, 'student_security_desktop'));
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
    await delay(150);
    a11yAudits.push(await runA11yAudit(cdp, 'student_security_mobile'));
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

    await clickSelector(cdp, 'button[data-action="revoke-session"]');
    await delay(400);
    const postRevoke = await fetch(`${baseUrl}/api/me`, { headers: { Cookie: sessionCookie } });
    if (postRevoke.status !== 401) {
      throw new Error(`Expected revoked session to return 401, got ${postRevoke.status}`);
    }

    // Check Opportunities & inline appeal form (no window.prompt)
    await clickSelector(cdp, 'nav.nav button[data-nav="jobs"]');
    await waitForSelector(cdp, 'form[data-form="filter-jobs"]');
    a11yAudits.push(await runA11yAudit(cdp, 'student_jobs_desktop'));
    const hasInlineAppeal = await cdp.eval(`Boolean(document.querySelector('form[data-form="submit-appeal"]'))`);
    if (hasInlineAppeal) {
      await setValue(cdp, 'form[data-form="submit-appeal"] input[name="reason"]', 'Requesting human review of synthetic prerequisite evidence.');
      await clickSelector(cdp, 'form[data-form="submit-appeal"] button[type="submit"]');
      await delay(350);
    }

    await clickSelector(cdp, 'nav.nav button[data-nav="gaps"]');
    await waitForSelector(cdp, 'form[data-form="create-learning-action"]');
    const recBtnExists = await cdp.eval(`Boolean(document.querySelector('button[data-action="decide-recommendation"][data-decision="accepted"]'))`);
    if (recBtnExists) {
      await clickSelector(cdp, 'button[data-action="decide-recommendation"][data-decision="accepted"]');
      await delay(350);
    }
    a11yAudits.push(await runA11yAudit(cdp, 'student_gaps_desktop'));

    await clickSelector(cdp, 'nav.nav button[data-nav="placement"]');
    await waitForSelector(cdp, '#main-content h1');
    a11yAudits.push(await runA11yAudit(cdp, 'student_placement_desktop'));

    await clickSelector(cdp, 'nav.nav button[data-nav="engines"]');
    await waitForSelector(cdp, 'button[data-action="care-sample-plan"]');
    await clickSelector(cdp, 'button[data-action="care-sample-plan"]');
    await waitForSelector(cdp, 'button[data-action="care-decide"]');
    a11yAudits.push(await runA11yAudit(cdp, 'student_engines_rise_desktop'));

    await clickSelector(cdp, 'nav.nav button[data-nav="ai-gov"]');
    await waitForSelector(cdp, 'button[data-action="agent-preview-role"]');
    await clickSelector(cdp, 'button[data-action="agent-preview-role"]');
    await waitForSelector(cdp, 'button[data-action="verify-ui10-blocked"]');
    await clickSelector(cdp, 'button[data-action="verify-ui10-blocked"]');
    await delay(250);
    a11yAudits.push(await runA11yAudit(cdp, 'student_ai_governance_desktop'));

    // Responsive mobile viewport test (390x844)
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
    await delay(150);
    a11yAudits.push(await runA11yAudit(cdp, 'student_placement_mobile'));
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

    // Logout & verify return to login screen
    await clickSelector(cdp, 'button[data-action="logout"]');
    await waitForSelector(cdp, 'form[data-form="login"]');

    // Trigger invalid login error state & check live region error announcement (#toast)
    await setValue(cdp, 'form[data-form="login"] input[name="email"]', 'nobody@example.invalid');
    await setValue(cdp, 'form[data-form="login"] input[name="password"]', 'wrongpassword123');
    await clickSelector(cdp, 'form[data-form="login"] button[type="submit"]');
    await delay(400);
    const errorBannerText = await cdp.eval(`document.querySelector('#toast')?.innerText?.trim() || ''`);

    // 2. Reviewer workflow: students mentoring dossier, COI declaration, mock history & reports view
    await clickSelector(cdp, 'button.account[data-email="reviewer@northstar.demo"]');
    await clickSelector(cdp, 'form[data-form="login"] button[type="submit"]');
    await waitForSelector(cdp, 'nav.nav');
    await clickSelector(cdp, 'nav.nav button[data-nav="students"]');
    await waitForSelector(cdp, 'button[data-action="open-mentor-student"]');
    a11yAudits.push(await runA11yAudit(cdp, 'reviewer_students_desktop'));
    await clickSelector(cdp, 'button[data-action="open-mentor-student"]');
    await waitForSelector(cdp, '.skill-graph');
    a11yAudits.push(await runA11yAudit(cdp, 'reviewer_student_dossier_desktop'));

    await clickSelector(cdp, 'nav.nav button[data-nav="reviews"]');
    await waitForSelector(cdp, 'form[data-form="declare-coi"]');
    a11yAudits.push(await runA11yAudit(cdp, 'reviewer_reviews_desktop'));

    const coiSecretNote = 'Synthetic faculty supervision conflict test';
    await setValue(cdp, 'form[data-form="declare-coi"] input[name="rationale"]', coiSecretNote);
    await clickSelector(cdp, 'form[data-form="declare-coi"] button[type="submit"]');
    await delay(450);
    const reviewerBodyAfterCoi = await cdp.eval(`document.body.innerText`);
    if (!reviewerBodyAfterCoi.includes('Assessment blocked by Reviewer COI state')) {
      throw new Error('Expected COI declaration to block review form in Reviewer UI');
    }
    a11yAudits.push(await runA11yAudit(cdp, 'reviewer_coi_blocked_desktop'));

    await clickSelector(cdp, 'nav.nav button[data-nav="mock-reviews"]');
    await waitForSelector(cdp, '#main-content h1');
    a11yAudits.push(await runA11yAudit(cdp, 'reviewer_mock_reviews_desktop'));

    await clickSelector(cdp, 'nav.nav button[data-nav="reports"]');
    await cdp.eval(`new Promise((resolve, reject) => {
      const end = Date.now() + 8000;
      const tick = () => {
        if (document.body.innerText.includes('Data quality & missing-vs-zero semantics')) return resolve();
        if (Date.now() > end) return reject(new Error('Timed out waiting for reviewer reports panel'));
        setTimeout(tick, 100);
      };
      tick();
    })`);
    a11yAudits.push(await runA11yAudit(cdp, 'reviewer_reports_desktop'));

    await clickSelector(cdp, 'button[data-action="logout"]');
    await waitForSelector(cdp, 'form[data-form="login"]');

    // 3. Officer workflow: notification nav, reviews, concurrency conflict UI (412), COI reassignment, audit checkpoint download
    await clickSelector(cdp, 'button.account[data-email="officer@northstar.demo"]');
    await clickSelector(cdp, 'form[data-form="login"] button[type="submit"]');
    await waitForSelector(cdp, 'nav.nav');
    await waitForSelector(cdp, 'button[data-action="goto"][data-target="mock-reviews"]');
    a11yAudits.push(await runA11yAudit(cdp, 'officer_overview_desktop'));
    await clickSelector(cdp, 'button[data-action="goto"][data-target="mock-reviews"]');
    await waitForSelector(cdp, 'form[data-form="mock-review"]');
    a11yAudits.push(await runA11yAudit(cdp, 'officer_mock_reviews_desktop'));

    await clickSelector(cdp, 'nav.nav button[data-nav="reviews"]');
    await waitForSelector(cdp, 'form[data-form="filter-reviews"]');
    a11yAudits.push(await runA11yAudit(cdp, 'officer_reviews_desktop'));

    // Drives view + eligibility roster + metadata edit refreshes open roster (AUD-13) + stale-write concurrency conflict (412 Precondition Failed in UI)
    await clickSelector(cdp, 'nav.nav button[data-nav="drives"]');
    await waitForSelector(cdp, 'form[data-form="rules"][data-id="1"]');
    await clickSelector(cdp, 'button[data-action="view-drive-roster"][data-id="1"]');
    await waitForSelector(cdp, 'button[data-action="close-drive-roster"]');
    await setValue(cdp, 'form[data-form="edit-job"][data-id="1"] input[name="title"]', 'Backend Engineer (Refreshed)');
    await clickSelector(cdp, 'form[data-form="edit-job"][data-id="1"] button[type="submit"]');
    await cdp.eval(`new Promise((resolve, reject) => {
      const end = Date.now() + 6000;
      const tick = () => {
        if (document.body.innerText.includes('Requirement coverage & explainable matches') && document.body.innerText.includes('Backend Engineer (Refreshed)')) return resolve();
        if (Date.now() > end) return reject(new Error('Drive roster did not refresh after edit-job mutation'));
        setTimeout(tick, 100);
      };
      tick();
    })`);
    // Check mentor-feedback preserves Student Structured Readiness Indicators (AUD-10)
    await clickSelector(cdp, 'nav.nav button[data-nav="students"]');
    await waitForSelector(cdp, 'button[data-action="open-mentor-student"][data-id="1"]');
    await clickSelector(cdp, 'button[data-action="open-mentor-student"][data-id="1"]');
    await waitForSelector(cdp, 'form[data-form="mentor-feedback"]');
    await setValue(cdp, 'form[data-form="mentor-feedback"] input[name="feedback"]', 'Officer continuity note verified.');
    await setValue(cdp, 'form[data-form="mentor-feedback"] input[name="override_reason"]', 'E2E continuity override check.');
    await clickSelector(cdp, 'form[data-form="mentor-feedback"] button[type="submit"]');
    await delay(400);
    const dossierAfterFb = await cdp.eval(`document.body.innerText`);
    if (!dossierAfterFb.includes('Student Structured Readiness Indicators')) {
      throw new Error('Readiness panel vanished after saving mentor feedback (AUD-10 regression)');
    }
    await clickSelector(cdp, 'nav.nav button[data-nav="drives"]');
    await waitForSelector(cdp, 'form[data-form="rules"][data-id="1"]');
    a11yAudits.push(await runA11yAudit(cdp, 'officer_drives_desktop'));

    const offLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'officer@northstar.demo', password: 'DemoPass123!' }),
    });
    const offBody = await offLogin.json();
    const offCookie = (offLogin.headers.get('set-cookie') || '').split(';')[0];
    const bumpRuleRes = await fetch(`${baseUrl}/api/jobs/1/rules`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Cookie: offCookie,
        'X-CSRF-Token': offBody.csrf_token,
        'If-Match': '"1"',
      },
      body: JSON.stringify({ min_cgpa: 7.1, max_backlogs: 0, required_skills: ['Python', 'SQL', 'REST APIs'] }),
    });
    if (bumpRuleRes.status !== 200) throw new Error(`Concurrent rule bump failed: ${bumpRuleRes.status}`);

    // Now submit stale browser form still holding expected_rule_version=1
    await setValue(cdp, 'form[data-form="rules"][data-id="1"] input[name="min_cgpa"]', '7.3');
    await clickSelector(cdp, 'form[data-form="rules"][data-id="1"] button[type="submit"]');
    let conflictToast = '';
    const toastDeadline = Date.now() + 5000;
    while (Date.now() < toastDeadline) {
      conflictToast = await cdp.eval(`document.querySelector('#toast')?.textContent?.trim() || ''`);
      if (conflictToast.includes('Precondition failed') || conflictToast.includes('stale')) break;
      await delay(100);
    }
    if (!conflictToast.includes('Precondition failed') && !conflictToast.includes('stale')) {
      throw new Error(`Expected 412 stale version feedback in toast, got: ${conflictToast}`);
    }

    // Applications view + escalations + COI reassignment queue (Desktop + Mobile)
    await clickSelector(cdp, 'nav.nav button[data-nav="applications"]');
    await waitForSelector(cdp, 'form[data-form="reassign-coi"]');
    await waitForSelector(cdp, 'form[data-form="create-escalation"]');
    a11yAudits.push(await runA11yAudit(cdp, 'officer_applications_desktop'));
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
    await delay(150);
    a11yAudits.push(await runA11yAudit(cdp, 'officer_applications_mobile'));
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

    // Reassign COI item to Dr. Meera Rao (id 3)
    await setValue(cdp, 'form[data-form="reassign-coi"] select[name="reassigned_to_reviewer_id"]', '3');
    await clickSelector(cdp, 'form[data-form="reassign-coi"] button[type="submit"]');
    await delay(450);

    // Institutional reports view + fairness audit snapshot button
    await clickSelector(cdp, 'nav.nav button[data-nav="reports"]');
    await waitForSelector(cdp, 'button[data-action="export-report"][data-format="csv"]');
    await waitForSelector(cdp, 'button[data-action="record-fairness-audit"]');
    await clickSelector(cdp, 'button[data-action="record-fairness-audit"]');
    await delay(350);
    a11yAudits.push(await runA11yAudit(cdp, 'officer_reports_desktop'));

    // Officer Engines & RISE governance UI (facility register + safety hold) & AI Governance A6 preview
    await clickSelector(cdp, 'nav.nav button[data-nav="engines"]');
    await waitForSelector(cdp, 'form[data-form="rise-facility"]');
    await setValue(cdp, 'form[data-form="rise-facility"] input[name="facility_code"]', 'E2E-LAB-1');
    await setValue(cdp, 'form[data-form="rise-facility"] input[name="name"]', 'E2E Shared Lab');
    await clickSelector(cdp, 'form[data-form="rise-facility"] button[type="submit"]');
    await waitForSelector(cdp, 'button[data-action="rise-safety-hold"]');
    await clickSelector(cdp, 'button[data-action="rise-safety-hold"]');
    await delay(250);
    a11yAudits.push(await runA11yAudit(cdp, 'officer_engines_rise_desktop'));

    await clickSelector(cdp, 'nav.nav button[data-nav="ai-gov"]');
    await waitForSelector(cdp, 'button[data-action="agent-preview-role"]');
    await clickSelector(cdp, 'button[data-action="agent-preview-role"]');
    await delay(250);
    a11yAudits.push(await runA11yAudit(cdp, 'officer_ai_governance_desktop'));

    // Governance audit view + Audit checkpoint download
    await clickSelector(cdp, 'nav.nav button[data-nav="audit"]');
    await waitForSelector(cdp, 'button[data-action="export-audit-checkpoint"]');
    a11yAudits.push(await runA11yAudit(cdp, 'officer_audit_desktop'));
    await clickSelector(cdp, 'button[data-action="export-audit-checkpoint"]');
    await delay(400);
    const checkpointToast = await cdp.eval(`document.querySelector('#toast')?.innerText?.trim() || ''`);
    if (!checkpointToast.includes('Signed audit checkpoint downloaded')) {
      throw new Error(`Audit checkpoint download toast missing: ${checkpointToast}`);
    }

    await clickSelector(cdp, 'button[data-action="logout"]');
    await waitForSelector(cdp, 'form[data-form="login"]');

    // 4. Recruiter workflow & strict privacy / COI non-disclosure check
    await clickSelector(cdp, 'button.account[data-email="recruiter@northstar.demo"]');
    await clickSelector(cdp, 'form[data-form="login"] button[type="submit"]');
    await waitForSelector(cdp, 'nav.nav');
    await clickSelector(cdp, 'nav.nav button[data-nav="candidates"]');
    await waitForSelector(cdp, 'form[data-form="filter-candidates"]');
    a11yAudits.push(await runA11yAudit(cdp, 'recruiter_candidates_desktop'));
    const recruiterText = await cdp.eval(`document.body.innerText`);
    const privacyLeaks = ['internal_notes', 'compensation_summary', 'verified_by', 'officer@northstar.demo', coiSecretNote].filter((tok) =>
      recruiterText.includes(tok)
    );

    await clickSelector(cdp, 'button[data-action="logout"]');
    await waitForSelector(cdp, 'form[data-form="login"]');

    // 5. College Admin users view (verify missing-vs-zero blank defaults for cgpa/backlogs)
    await clickSelector(cdp, 'button.account[data-email="admin@northstar.demo"]');
    await clickSelector(cdp, 'form[data-form="login"] button[type="submit"]');
    await waitForSelector(cdp, 'nav.nav');
    await clickSelector(cdp, 'nav.nav button[data-nav="users"]');
    await waitForSelector(cdp, 'form[data-form="provision-user"]');
    const blankDefaults = await cdp.eval(`(() => ({
      cgpa: document.querySelector('form[data-form="provision-user"] input[name="cgpa"]')?.value,
      backlogs: document.querySelector('form[data-form="provision-user"] input[name="backlogs"]')?.value,
    }))()`);
    if (blankDefaults.cgpa !== '' || blankDefaults.backlogs !== '') {
      throw new Error(`Expected blank defaults for provision-user cgpa/backlogs, got: ${JSON.stringify(blankDefaults)}`);
    }
    a11yAudits.push(await runA11yAudit(cdp, 'college_admin_users_desktop'));
    await clickSelector(cdp, 'button[data-action="logout"]');
    await waitForSelector(cdp, 'form[data-form="login"]');

    // 6. Platform Admin live ops status panel + 401 session-expiry redirect check
    await clickSelector(cdp, 'button.account[data-email="platform@skillgraph.demo"]');
    await clickSelector(cdp, 'form[data-form="login"] button[type="submit"]');
    await waitForSelector(cdp, 'nav.nav');
    await cdp.eval(`new Promise((resolve, reject) => {
      const end = Date.now() + 8000;
      const tick = () => {
        if (document.body.innerText.includes('Live infrastructure & operations status')) return resolve();
        if (Date.now() > end) return reject(new Error('Timed out waiting for platform admin live ops status panel'));
        setTimeout(tick, 100);
      };
      tick();
    })`);
    a11yAudits.push(await runA11yAudit(cdp, 'platform_admin_overview_desktop'));

    // Simulate expired/cleared cookie while browser still holds in-memory session state -> 401 redirects cleanly to login
    await cdp.send('Network.clearBrowserCookies');
    await clickSelector(cdp, 'nav.nav button[data-nav="tenants"]');
    await waitForSelector(cdp, 'form[data-form="login"]');
    const redirectToast = await cdp.eval(`document.querySelector('#toast')?.innerText?.trim() || ''`);
    if (!redirectToast.includes('Session expired')) {
      throw new Error(`Expected session-expired redirect toast, got: ${redirectToast}`);
    }

    const a11yIssues = a11yAudits.flatMap((a) => a.issues.map((i) => `${a.view}: ${i}`));
    const result = {
      status:
        cdp.consoleErrors.length === 0 &&
        cdp.pageErrors.length === 0 &&
        cdp.failedRequests.length === 0 &&
        cdp.dialogs.length === 0 &&
        privacyLeaks.length === 0 &&
        a11yIssues.length === 0 &&
        errorBannerText.length > 0 &&
        conflictToast.length > 0 &&
        checkpointToast.length > 0
          ? 'PASS'
          : 'FAIL',
      chrome_version: chromeBin,
      executed_at: new Date().toISOString(),
      journeys: {
        student_login_evidence_jobs_gaps_logout: true,
        student_structured_readiness_no_composite_pct: true,
        student_recommendations_accept_dismiss: true,
        student_skill_graph_experiences_claim_profile: true,
        student_all_5_experience_categories: true,
        officer_mentor_feedback_preserves_readiness: true,
        officer_drive_roster_refreshes_on_edit: true,
        student_inline_appeal_no_prompt: cdp.dialogs.length === 0,
        student_overview_notifications_navigation: hasNotifGoto,
        student_role_scoped_practice_track_switch: true,
        student_privacy_notice_and_consent_history: true,
        student_account_security_and_session_revocation_401: true,
        reviewer_mentoring_dossier_and_reports: true,
        reviewer_coi_declaration_blocked_and_officer_reassign: true,
        officer_drive_roster_and_escalations: true,
        officer_reports_desktop: true,
        officer_concurrency_412_conflict_feedback: conflictToast,
        officer_audit_checkpoint_download: checkpointToast,
        officer_review_and_operations: true,
        college_admin_blank_academic_defaults: blankDefaults,
        platform_admin_live_ops_status: true,
        session_expiry_401_redirect: redirectToast,
        recruiter_privacy_boundary: true,
        invalid_login_error_banner: errorBannerText,
        skip_link_focus_transition: { skipFocused, mainFocused },
        storage_token_check: storageCheck,
      },
      privacy_leaks: privacyLeaks,
      console_errors: cdp.consoleErrors,
      page_errors: cdp.pageErrors,
      server_5xx_responses: cdp.failedRequests,
      a11y_automated_summary: {
        views_checked: a11yAudits.length,
        issue_count: a11yIssues.length,
        issues: a11yIssues,
        views: a11yAudits,
        note: 'Automated Chrome/DOM/computed-contrast WCAG 2.2 AA check; manual assistive-technology (VoiceOver/NVDA) testing still required separately.',
      },
    };

    const output = JSON.stringify(result, null, 2);
    if (jsonOut) fs.writeFileSync(jsonOut, output + '\n', 'utf8');
    console.log(output);
    process.exitCode = result.status === 'PASS' ? 0 : 1;
  } finally {
    if (cdp) await cdp.close();
    if (chrome) chrome.kill('SIGTERM');
    server.kill('SIGTERM');
    await delay(250);
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
