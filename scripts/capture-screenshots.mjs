import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSanitizer, sanitizeLog } from '../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const outDir = path.join(rootDir, 'docs', 'screenshots');
const tmpHtmlDir = path.join(rootDir, '.tmp-screenshots');

const CHROME_PATH = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

fs.mkdirSync(outDir, { recursive: true });
fs.mkdirSync(tmpHtmlDir, { recursive: true });

function esc(s) {
  return s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

function captureHtml(name, html, width, height) {
  const htmlFile = path.join(tmpHtmlDir, `${name}.html`);
  const pngFile = path.join(tmpHtmlDir, `${name}.png`);
  const jpgFile = path.join(outDir, `${name}.jpg`);

  fs.writeFileSync(htmlFile, html, 'utf8');

  execFileSync(
    CHROME_PATH,
    [
      '--headless',
      '--disable-gpu',
      '--no-sandbox',
      '--hide-scrollbars',
      `--window-size=${width},${height}`,
      `--screenshot=${pngFile}`,
      `file://${htmlFile}`,
    ],
    { stdio: 'pipe' },
  );

  execFileSync(
    'sips',
    ['-s', 'format', 'jpeg', '-s', 'formatOptions', '92', pngFile, '--out', jpgFile],
    { stdio: 'pipe' },
  );

  const kb = Math.round(fs.statSync(jpgFile).size / 1024);
  console.log(`Captured ${path.relative(rootDir, jpgFile)} (${kb} KB)`);
}

const rawInput = {
  email: 'user@example.com',
  password: '123456',
  token: 'secret-token',
  apiKey: 'sk-proj-live9876543210abcdef',
  headers: {
    authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiam9obiJ9.sig12345',
  },
  webhookUrl: 'https://hooks.site.com/cb?token=secret99&retry=1',
  userId: 10,
};

const safeOutput = sanitizeLog(rawInput);

const overviewHtml = `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; padding: 28px 32px;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      background: radial-gradient(circle at 12% 10%, #064e3b 0%, #090d1a 55%, #020617 100%);
      color: #f8fafc;
    }
    .hero {
      display: flex; justify-content: space-between; align-items: flex-end;
      margin-bottom: 18px; padding-bottom: 12px;
      border-bottom: 1px solid rgba(148,163,184,0.18);
    }
    .badge {
      display: inline-block; font-size: 11px; font-weight: 800; letter-spacing: 0.08em;
      padding: 4px 10px; border-radius: 999px; background: rgba(16,185,129,0.2);
      color: #34d399; margin-bottom: 6px;
    }
    h1 { margin: 0 0 4px; font-size: 23px; font-weight: 800; }
    .sub { margin: 0; font-size: 13px; color: #94a3b8; }
    .meta {
      font-size: 11.5px; font-weight: 600; color: #cbd5e1;
      background: rgba(30,41,59,0.8); border: 1px solid #334155;
      padding: 6px 12px; border-radius: 999px;
    }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }
    .card {
      background: #0f172a; border: 1px solid #1e293b; border-radius: 14px; overflow: hidden;
      box-shadow: 0 14px 32px rgba(0,0,0,0.35);
    }
    .bar {
      display: flex; align-items: center; justify-content: space-between;
      padding: 10px 14px; background: #1e293b; font-size: 12px; font-weight: 700;
    }
    .pill-bad { background: rgba(239,68,68,0.18); color: #f87171; padding: 2px 9px; border-radius: 999px; font-size: 11px; }
    .pill-ok { background: rgba(16,185,129,0.18); color: #34d399; padding: 2px 9px; border-radius: 999px; font-size: 11px; }
    .pill-lib { background: rgba(99,102,241,0.22); color: #a5b4fc; padding: 2px 9px; border-radius: 999px; font-size: 11px; }
    pre {
      margin: 0; padding: 14px 16px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12.2px; line-height: 1.55; white-space: pre-wrap; color: #e2e8f0;
    }
  </style>
</head>
<body>
  <div class="hero">
    <div>
      <div class="badge">LOG-SANITIZER-PRO · ZERO DEPENDENCIES</div>
      <h1>Automatically Scrub Passwords, Tokens, API Keys &amp; Emails</h1>
      <p class="sub">Zero-config log sanitization for Node.js, Pino, Winston, Error objects, and nested JSON payloads.</p>
    </div>
    <div class="meta">Pino · Winston · CLI · Circular-Safe</div>
  </div>

  <div class="grid-2">
    <div class="card">
      <div class="bar"><span>Unsafe Raw Log Payload</span><span class="pill-bad">Leaks Credentials</span></div>
      <pre>${esc(JSON.stringify(rawInput, null, 2))}</pre>
    </div>
    <div class="card">
      <div class="bar"><span>sanitizeLog(payload)</span><span class="pill-ok">Safe Output</span></div>
      <pre>${esc(JSON.stringify(safeOutput, null, 2))}</pre>
    </div>
  </div>

  <div class="grid-2" style="margin-bottom:0">
    <div class="card">
      <div class="bar"><span>Pino Integration</span><span class="pill-lib">1 Line Setup</span></div>
      <pre>import pino from 'pino';
import { createPinoHooks } from 'log-sanitizer-pro';

const logger = pino({
  hooks: createPinoHooks(),
});</pre>
    </div>
    <div class="card">
      <div class="bar"><span>Winston Integration</span><span class="pill-lib">Symbol-Safe</span></div>
      <pre>import winston from 'winston';
import { createWinstonSanitizer } from 'log-sanitizer-pro';

const logger = winston.createLogger({
  format: winston.format.combine(
    createWinstonSanitizer(),
    winston.format.json(),
  ),
});</pre>
    </div>
  </div>
</body>
</html>`;

captureHtml('log-sanitizer-overview', overviewHtml, 1140, 720);

const customSanitizer = createSanitizer({
  hashSecret: 'audit-2026',
  allowKeys: ['tokenType'],
  redactPaths: ['user.ssn'],
  rules: [
    { name: 'national-id', keyPatterns: ['nationalId'], mode: 'partial' },
    { name: 'audit-id', keyPatterns: ['customerId'], mode: 'hash' },
    { name: 'otp', keyPatterns: ['otp'], mode: 'custom', maskFn: (v) => `***(${v.length}d)` },
  ],
});

const customOutput = customSanitizer.sanitize({
  tokenType: 'Bearer',
  user: { name: 'Reza', ssn: '123-45-6789' },
  nationalId: '001234567890',
  customerId: 'cust_88412',
  otp: '482910',
  cardNumber: '4111-1111-1111-9876',
});

const rulesHtml = `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0; padding: 28px 32px;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      background: radial-gradient(circle at 12% 0%, #eef2ff 0%, #f8fafc 55%, #f1f5f9 100%);
      color: #0f172a;
    }
    .hero { margin-bottom: 16px; padding-bottom: 12px; border-bottom: 1px solid #e2e8f0; }
    .badge {
      display: inline-block; font-size: 11px; font-weight: 800; letter-spacing: 0.08em;
      padding: 4px 10px; border-radius: 999px; background: rgba(79,70,229,0.12); color: #4338ca; margin-bottom: 6px;
    }
    h1 { margin: 0 0 4px; font-size: 22px; font-weight: 800; }
    .sub { margin: 0; font-size: 13px; color: #475569; }
    .grid { display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 18px; }
    .card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 14px; overflow: hidden; box-shadow: 0 8px 24px rgba(15,23,42,0.06); }
    .bar { padding: 10px 14px; background: #f1f5f9; border-bottom: 1px solid #e2e8f0; font-size: 12px; font-weight: 700; color: #334155; }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    th { text-align: left; padding: 9px 12px; font-size: 11px; text-transform: uppercase; color: #64748b; border-bottom: 1px solid #e2e8f0; }
    td { padding: 9px 12px; border-bottom: 1px solid #f1f5f9; }
    code { font-family: ui-monospace, monospace; background: #f1f5f9; padding: 2px 6px; border-radius: 6px; font-size: 11.5px; }
    pre { margin: 0; padding: 14px 16px; font-family: ui-monospace, monospace; font-size: 12px; line-height: 1.5; background: #0f172a; color: #e2e8f0; }
  </style>
</head>
<body>
  <div class="hero">
    <div class="badge">CUSTOM RULES · VENDOR SECRET DETECTION · CLI</div>
    <h1>Configurable Redaction, Custom Masking Modes &amp; Vendor Key Scanners</h1>
    <p class="sub">Combine built-in AWS, OpenAI, GitHub, Stripe &amp; JWT scrubbers with your own field/path rules.</p>
  </div>
  <div class="grid">
    <div class="card">
      <div class="bar">Built-In &amp; Custom Masking Modes</div>
      <table>
        <thead><tr><th>Rule / Target</th><th>Mode</th><th>Example Output</th></tr></thead>
        <tbody>
          <tr><td><code>password</code>, <code>secret</code>, <code>pin</code></td><td><code>redact</code></td><td><code>[REDACTED]</code></td></tr>
          <tr><td><code>token</code>, <code>Bearer</code>, <code>JWT</code></td><td><code>redact</code></td><td><code>[REDACTED]</code></td></tr>
          <tr><td><code>email</code></td><td><code>email</code></td><td><code>u***@example.com</code></td></tr>
          <tr><td><code>cardNumber</code></td><td><code>last4</code></td><td><code>************9876</code></td></tr>
          <tr><td><code>nationalId</code> (custom)</td><td><code>partial</code></td><td><code>0012****7890</code></td></tr>
          <tr><td><code>customerId</code> (custom HMAC)</td><td><code>hash</code></td><td><code>[REDACTED:3f8b...]</code></td></tr>
          <tr><td>URL <code>?token=...&amp;api_key=...</code></td><td><code>url-query</code></td><td><code>?token=[REDACTED]</code></td></tr>
        </tbody>
      </table>
    </div>
    <div class="card">
      <div class="bar">Sanitized Output With Custom Rules</div>
      <pre>${esc(JSON.stringify(customOutput, null, 2))}</pre>
    </div>
  </div>
</body>
</html>`;

captureHtml('log-sanitizer-rules-and-cli', rulesHtml, 1140, 560);
fs.rmSync(tmpHtmlDir, { recursive: true, force: true });
