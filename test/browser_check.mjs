// Headless Chrome against a real beam, through the DevTools protocol: the console page
// (http://127.0.0.1) and a phone page (http://beam.test, mapped to the loopback, so it is
// NOT a secure context and crypto.subtle is missing, as on a phone over LAN http).
// Real encrypted uploads, downloads and texts both ways; every console message, failed
// or non-local request is collected and must stay at zero.
//
//   node test/browser_check.mjs build/beam CHROME [SCREENSHOT_DIR]
//   bun test/browser_check.mjs build/beam.exe "C:/Program Files/Google/Chrome/Application/chrome.exe"
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { deflateSync } from 'node:zlib';

const [beamPath, chromePath, shotDir] = process.argv.slice(2);
if (!beamPath || !chromePath) {
  console.error('usage: browser_check.mjs BEAM CHROME [SCREENSHOT_DIR]');
  process.exit(2);
}
let checks = 0;
const procs = [];
const fail = msg => {
  console.error('browser: FAIL: ' + msg);
  for (const p of procs) try { p.kill(); } catch (_) { /* gone */ }
  process.exit(1);
};
const check = (ok, msg) => { checks++; if (!ok) fail(msg); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sha = b => createHash('sha256').update(b).digest('hex');

// A real RGB PNG (w x h), so that the console's thumbnail can be checked by its size.
function crc32(buf) {
  let crc = 0xffffffff;
  for (const b of buf) {
    let c = (crc ^ b) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function png(w, h) {
  const rows = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++)
    for (let x = 0; x < w; x++) {
      const o = y * (w * 3 + 1) + 1 + x * 3;
      rows[o] = x * 4; rows[o + 1] = y * 4; rows[o + 2] = 160;
    }
  const chunk = (type, data) => {
    const td = Buffer.concat([Buffer.from(type), data]), len = Buffer.alloc(4), crc = Buffer.alloc(4);
    len.writeUInt32BE(data.length);
    crc.writeUInt32BE(crc32(td));
    return Buffer.concat([len, td, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(rows)), chunk('IEND', Buffer.alloc(0))]);
}

const tmp = mkdtempSync(join(tmpdir(), 'beam-browser-'));
const inbox = join(tmp, 'inbox'), dl = join(tmp, 'downloads'), profile = join(tmp, 'profile');
for (const d of [inbox, dl, profile]) mkdirSync(d);
const files = {
  queued: join(tmp, 'queued 3MiB.bin'),
  photo: join(tmp, 'photo 2.5MiB.jpg'),
  zh: join(tmp, '手机笔记 ✓.txt'),
  drop: join(tmp, 'dropped-from-desktop.bin'),
  png: join(tmp, 'pixel 64.png')
};
writeFileSync(files.queued, randomBytes(3 * 1048576 + 4321));
writeFileSync(files.photo, randomBytes(2.5 * 1048576));
writeFileSync(files.zh, '这是手机上的笔记，经 beam_crypto.wasm 加密上传。\n');
writeFileSync(files.drop, randomBytes(700000));
writeFileSync(files.png, png(64, 64));

// ---- beam
const beam = spawn(resolve(beamPath), ['--bind', '127.0.0.1', '-o', inbox, '-t', '来自电脑的预置消息 ✓', files.queued],
  { cwd: tmp, stdio: ['ignore', 'pipe', 'pipe'] });
procs.push(beam);
let beamOut = '';
beam.stdout.on('data', d => { beamOut += d.toString('utf8'); });
beam.stderr.on('data', d => { beamOut += d.toString('utf8'); });
for (let i = 0; i < 100 && !/ console +http/.test(beamOut); i++) await sleep(100);
const consoleUrl = (beamOut.match(/ console +(http\S+)/) || [])[1];
check(consoleUrl, 'beam prints its console URL');
const port = Number(consoleUrl.match(/:(\d+)\//)[1]);
const k = consoleUrl.match(/#k=([^&]+)/)[1];
const phoneUrl = `http://beam.test:${port}/#k=${k}`;

// ---- Chrome
const chrome = spawn(chromePath, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
  '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-background-networking',
  '--disable-component-update', '--disable-sync', '--metrics-recording-only', '--no-pings',
  `--host-resolver-rules=MAP beam.test 127.0.0.1`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
procs.push(chrome);
let chromeErr = '';
chrome.stderr.on('data', d => { chromeErr += d.toString(); });
for (let i = 0; i < 100 && !/DevTools listening on (ws:\S+)/.test(chromeErr); i++) await sleep(100);
const wsUrl = (chromeErr.match(/DevTools listening on (ws:\S+)/) || [])[1];
check(wsUrl, 'Chrome DevTools endpoint');

const ws = new WebSocket(wsUrl);
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
let nextId = 0;
const pending = new Map(), listeners = [];
ws.onmessage = e => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) {
    const { res, rej } = pending.get(m.id);
    pending.delete(m.id);
    if (m.error) rej(new Error(m.error.message)); else res(m.result);
  } else for (const l of listeners) l(m);
};
const send = (method, params = {}, sessionId) => new Promise((res, rej) => {
  const id = ++nextId;
  pending.set(id, { res, rej });
  ws.send(JSON.stringify(sessionId ? { id, method, params, sessionId } : { id, method, params }));
});

const allowedOrigins = [`http://127.0.0.1:${port}`, `http://beam.test:${port}`];
async function newPage(name) {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const p = { name, sessionId, errors: [], requests: [], badStatus: [], failed: [], violations: [] };
  p.send = (m, params) => send(m, params, sessionId);
  listeners.push(m => {
    if (m.sessionId !== sessionId) return;
    const q = m.params;
    if (m.method === 'Runtime.consoleAPICalled' && ['error', 'warning', 'assert'].includes(q.type))
      p.errors.push(`console.${q.type}: ${q.args.map(a => a.value ?? a.description).join(' ')}`);
    if (m.method === 'Runtime.exceptionThrown') p.errors.push('exception: ' + (q.exceptionDetails.exception?.description || q.exceptionDetails.text));
    if (m.method === 'Log.entryAdded' && ['error', 'warning'].includes(q.entry.level)) p.errors.push(`log ${q.entry.level}: ${q.entry.text} ${q.entry.url || ''}`);
    if (m.method === 'Network.requestWillBeSent') p.requests.push(q.request.url);
    if (m.method === 'Network.responseReceived' && q.response.status >= 400) p.badStatus.push(`${q.response.status} ${q.response.url}`);
    if (m.method === 'Network.loadingFailed' && !q.canceled) p.failed.push(`${q.errorText} ${q.type}`);
  });
  for (const d of ['Runtime.enable', 'Log.enable', 'Network.enable', 'Page.enable']) await p.send(d);
  return p;
}
async function evaluate(p, expr) {
  const r = await p.send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) fail(`${p.name}: ${expr}: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
  return r.result.value;
}
async function waitFor(p, expr, what, ms = 30000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    if (await evaluate(p, expr)) return;
    await sleep(100);
  }
  fail(`${p.name}: timed out waiting for ${what}`);
}
async function setFiles(p, paths) {
  const { result } = await p.send('Runtime.evaluate', { expression: "document.getElementById('file')" });
  await p.send('DOM.setFileInputFiles', { files: paths, objectId: result.objectId });
}
async function shot(p, file) {
  if (!shotDir) return;
  mkdirSync(shotDir, { recursive: true });
  const { data } = await p.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
  writeFileSync(join(shotDir, file), Buffer.from(data, 'base64'));
}
const downloads = new Map();
listeners.push(m => {
  if (m.method === 'Browser.downloadWillBegin') downloads.set(m.params.guid, { name: m.params.suggestedFilename, state: 'start' });
  if (m.method === 'Browser.downloadProgress' && downloads.has(m.params.guid)) downloads.get(m.params.guid).state = m.params.state;
});
await send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: dl, eventsEnabled: true });
async function waitDownload(name) {
  for (let i = 0; i < 300; i++) {
    for (const d of downloads.values()) if (d.name === name && d.state === 'completed' && existsSync(join(dl, name))) return readFileSync(join(dl, name));
    await sleep(100);
  }
  fail('download of ' + name + ' did not complete');
}

// ---- the console, on a desktop-sized window
const desk = await newPage('console');
await desk.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
await desk.send('Page.navigate', { url: consoleUrl });
await waitFor(desk, "typeof ver !== 'undefined' && ver > 0 && document.getElementById('qr').naturalWidth > 0", 'console ready, QR shown');
check(await evaluate(desk, "isHost && !document.getElementById('host').hidden && document.querySelectorAll('#ips .pill').length >= 1"),
  'console view with address pills');
check(await evaluate(desk, "document.getElementById('qr').src.startsWith('blob:')"), 'QR SVG from the C encoder, shown via a blob: URL');
check(await evaluate(desk, "document.getElementById('mode-badge').textContent") === 'ChaCha20-Poly1305', 'AEAD badge');
check((await evaluate(desk, "document.getElementById('phone-url').textContent")).includes('#k=' + k), 'console shows the phone URL');
check(await evaluate(desk, "getComputedStyle(document.documentElement).fontSynthesis") === 'none', 'font-synthesis: none');
check(await evaluate(desk, "getComputedStyle(document.body).backgroundColor === 'rgb(241, 237, 229)' && getComputedStyle(document.querySelector('.sheet')).backgroundColor === 'rgb(250, 248, 244)' && getComputedStyle(document.querySelector('.title')).color === 'rgb(24, 23, 21)'"),
  'light theme: page #f1ede5, sheet #faf8f4, text #181715');
await shot(desk, 'console-light.png');

// ---- the phone, mobile emulation, plain http on a LAN-like name
const phone = await newPage('phone');
await phone.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 3, mobile: true });
await phone.send('Emulation.setUserAgentOverride', {
  userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1'
});
await phone.send('Page.navigate', { url: phoneUrl });
await waitFor(phone, "typeof ver !== 'undefined' && ver > 0 && document.querySelectorAll('#out .item').length >= 1", 'phone ready');
check(await evaluate(phone, 'window.isSecureContext === false && typeof crypto.subtle === "undefined"'),
  'phone page is not a secure context: no crypto.subtle, everything goes through beam_crypto.wasm');
check(await evaluate(phone, '!isHost && document.getElementById("host").hidden && !document.getElementById("phone-hero").hidden'), 'phone view');
check(await evaluate(phone, 'document.documentElement.scrollWidth <= window.innerWidth'), 'no horizontal overflow at 390 px');
check(await evaluate(phone, "[...document.querySelectorAll('#msgs .msg-text')].some(e => e.textContent === '来自电脑的预置消息 ✓')"),
  'preloaded text shown on the phone');
await shot(phone, 'phone-light.png');

// upload two files from the phone, encrypted chunk by chunk in the WASM module
await setFiles(phone, [files.photo, files.zh]);
await waitFor(phone, "document.querySelectorAll('#transfers .item-meta.ok').length === 2", 'both uploads acknowledged', 60000);
const up1 = readFileSync(join(inbox, 'photo 2.5MiB.jpg')), up2 = readFileSync(join(inbox, '手机笔记 ✓.txt'));
check(sha(up1) === sha(readFileSync(files.photo)) && sha(up2) === sha(readFileSync(files.zh)), 'uploaded files: SHA-256 equal');
check(/\b3\b/.test(await evaluate(phone, "[...document.querySelectorAll('#transfers .item')].find(li => li.textContent.includes('photo 2.5MiB.jpg')).querySelector('.item-meta').textContent")),
  'the 2.5 MiB upload reports 3 authenticated chunks');
await waitFor(desk, "document.querySelectorAll('#in .item-meta.ok').length === 2", 'console lists both received files');
check(await evaluate(desk, `[...document.querySelectorAll('#in .item-meta.ok')].some(e => e.textContent.includes('${sha(up1).slice(0, 16)}'))`),
  'console shows the SHA-256 of the received file');

// texts both ways
const t1 = '手机 → 电脑：验证码 428517 ✓ 👋 https://example.org/?a=1&b=2';
await evaluate(phone, `document.getElementById('text').value = ${JSON.stringify(t1)}; document.getElementById('send-text').click(); true`);
await waitFor(desk, `[...document.querySelectorAll('#msgs .msg-text')].some(e => e.textContent === ${JSON.stringify(t1)})`, 'phone text on the console');
const t2 = '电脑 → 手机：收到 🎉\n第二行';
await evaluate(desk, `document.getElementById('text').value = ${JSON.stringify(t2)}; document.getElementById('send-text').click(); true`);
await waitFor(phone, `[...document.querySelectorAll('#msgs .msg-text')].some(e => e.textContent === ${JSON.stringify(t2)})`, 'console text on the phone');

// download to the phone: AEAD stream decrypted by the WASM module, then a one-time direct link
await evaluate(phone, "document.querySelector('#out .item .btn.primary').click(); true");
const got = await waitDownload('queued 3MiB.bin');
check(sha(got) === sha(readFileSync(files.queued)), 'AEAD download: SHA-256 equal (4 chunks)');
await waitFor(phone, "document.querySelector('#out .item-meta.ok') !== null", 'download marked authenticated');

// the console drops a file for the phone (it goes to the server over the loopback)
await setFiles(desk, [files.drop]);
await waitFor(phone, "[...document.querySelectorAll('#out .item-name')].some(e => e.textContent === 'dropped-from-desktop.bin')", 'dropped file listed on the phone');
await evaluate(phone, "document.getElementById('direct').checked = true; [...document.querySelectorAll('#out .item')].find(li => li.textContent.includes('dropped-from-desktop.bin')).querySelector('.btn').click(); true");
const got2 = await waitDownload('dropped-from-desktop.bin');
check(sha(got2) === sha(readFileSync(files.drop)), 'direct one-time download: SHA-256 equal');
check(await evaluate(desk, "document.querySelectorAll('#transfers .item').length === 0"),
  'a finished drop leaves no duplicate row in the console\'s transfer list');

// a PNG from the phone: a blob: thumbnail on the console, a lightbox closed by Esc and by the backdrop
await setFiles(phone, [files.png]);
await waitFor(phone, "document.querySelectorAll('#transfers .item-meta.ok').length === 3", 'PNG uploaded');
await waitFor(desk, "[...document.querySelectorAll('#in img.thumb')].some(i => i.src.startsWith('blob:') && i.naturalWidth === 64)",
  'blob: thumbnail of the PNG on the console');
check(await evaluate(desk, "[...document.querySelectorAll('#in .item.has-thumb')].some(li => li.textContent.includes('pixel 64.png') && li.querySelector('.item-top .btn'))"),
  'thumbnail row with a View button');
await waitFor(desk, "[...document.querySelectorAll('#in .item')].find(li => li.textContent.includes('photo 2.5MiB.jpg')).querySelector('img.thumb').hidden",
  'a .jpg that does not decode gets no broken thumbnail');
await desk.send('Page.bringToFront');
await evaluate(desk, "[...document.querySelectorAll('#in img.thumb')].find(i => i.naturalWidth === 64).click(); true");
await waitFor(desk, "!document.getElementById('lightbox').hidden && document.getElementById('lb-img').naturalWidth === 64", 'lightbox with the image');
check(await evaluate(desk, "document.getElementById('lb-name').textContent === 'pixel 64.png' && document.getElementById('lb-img').src.startsWith('blob:') && document.activeElement === document.getElementById('lb-close')"),
  'lightbox: name, blob: image, focus on Close');
await shot(desk, 'console-lightbox.png');
for (const type of ['keyDown', 'keyUp'])
  await desk.send('Input.dispatchKeyEvent', { type, key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
await waitFor(desk, "document.getElementById('lightbox').hidden", 'Esc closes the lightbox');
await evaluate(desk, "[...document.querySelectorAll('#in .item')].find(li => li.textContent.includes('pixel 64.png')).querySelector('.item-top .btn').click(); true");
await waitFor(desk, "!document.getElementById('lightbox').hidden", 'View opens the lightbox');
await evaluate(desk, "document.getElementById('lightbox').click(); true");
check(await evaluate(desk, "document.getElementById('lightbox').hidden"), 'a click on the backdrop closes the lightbox');

// removed on the console: gone from the phone at once, nothing left behind on the console
await phone.send('Page.bringToFront');
await evaluate(desk, "[...document.querySelectorAll('#out .item .btn')].forEach(b => b.click()); true");
await waitFor(phone, "document.querySelectorAll('#out .item').length === 0 && !document.getElementById('out-empty').hidden",
  'the phone\'s list empties (#out-empty visible) after the console removed both files', 10000);
check(await evaluate(desk, "document.querySelectorAll('#out .item').length === 0 && document.querySelectorAll('#transfers .item').length === 0"),
  'console: nothing left to send, no leftover transfer row');

// back to the page (focus, visibility, network): the phone asks for a fresh snapshot (v=0) at once
await sleep(1700);
const kicks = () => phone.requests.filter(u => /\/api\/state\?v=0&/.test(u)).length;
const kicksBefore = kicks();
await evaluate(phone, "window.dispatchEvent(new Event('focus')); true");
for (let i = 0; i < 30 && kicks() === kicksBefore; i++) await sleep(100);
check(kicks() > kicksBefore, 'focus on the phone page drops the waiting poll and asks for v=0 at once');

// language and theme, shared with acuens.github.io
await evaluate(phone, "document.getElementById('btn-en').click(); document.getElementById('btn-theme').click(); true");
check(await evaluate(phone, "document.documentElement.dataset.theme === 'dark' && localStorage.getItem('acuens_card_theme') === 'dark' && localStorage.getItem('acuens_card_lang') === 'en' && document.documentElement.lang === 'en'"),
  'theme and language stored under the acuens keys');
check(await evaluate(phone, 'document.documentElement.scrollWidth <= window.innerWidth'), 'no horizontal overflow in dark/English');
check(await evaluate(phone, "[...document.querySelectorAll('#transfers .item-meta, #out .item-meta')].every(e => !/[\\u4e00-\\u9fff]/.test(e.textContent))"),
  'finished transfers and downloads are relabelled in English');
await sleep(600); // let the 0.16 s colour transitions finish before the screenshot
await shot(phone, 'phone-dark-en.png');
await desk.send('Page.bringToFront'); // a background tab does not run CSS transitions
await evaluate(desk, "document.getElementById('btn-theme').click(); true");
await sleep(600);
const darkColours = await evaluate(desk, "[getComputedStyle(document.body).backgroundColor, getComputedStyle(document.querySelector('.sheet')).backgroundColor, getComputedStyle(document.querySelector('.title')).color].join(' / ')");
check(darkColours === 'rgb(11, 13, 14) / rgb(17, 19, 21) / rgb(240, 238, 232)', 'dark theme: page #0b0d0e, sheet #111315, text #f0eee8: ' + darkColours);
await shot(desk, 'console-dark.png');

// ---- everything observed in normal use
const pages = [desk, phone];
const errors = pages.flatMap(p => p.errors.map(e => `${p.name}: ${e}`));
const bad = pages.flatMap(p => p.badStatus.map(e => `${p.name}: ${e}`));
const failed = pages.flatMap(p => p.failed.map(e => `${p.name}: ${e}`));
const outside = pages.flatMap(p => p.requests.filter(u => !(allowedOrigins.some(o => u.startsWith(o + '/')) || u.startsWith('blob:') || u.startsWith('data:') || u === 'about:blank')));
const nreq = pages.reduce((n, p) => n + p.requests.length, 0);
check(errors.length === 0, 'console errors or warnings:\n' + errors.join('\n'));
check(bad.length === 0, 'HTTP errors (404 and others):\n' + bad.join('\n'));
check(failed.length === 0, 'failed requests:\n' + failed.join('\n'));
check(outside.length === 0, 'requests outside the beam origin:\n' + outside.join('\n'));

// ---- the CSP is enforced: an injected inline script and an outside fetch are both refused
const csp = await evaluate(phone, `(async () => {
  const seen = [];
  document.addEventListener('securitypolicyviolation', e => seen.push(e.violatedDirective));
  const s = document.createElement('script'); s.textContent = 'window.__inline = 1'; document.body.append(s);
  let fetched = 'allowed';
  try { await fetch('https://example.org/'); } catch (_) { fetched = 'blocked'; }
  await new Promise(r => setTimeout(r, 300));
  return { inline: window.__inline === 1 ? 'ran' : 'blocked', fetched, seen };
})()`);
check(csp.inline === 'blocked' && csp.fetched === 'blocked' && csp.seen.some(d => d.startsWith('script-src')) && csp.seen.some(d => d.startsWith('connect-src')),
  'CSP blocks inline script and outside fetch: ' + JSON.stringify(csp));
const blockedOutside = phone.requests.filter(u => u.startsWith('https://example.org')).length;

// ---- stop from the console
await evaluate(desk, "window.confirm = () => true; document.getElementById('stop').click(); true");
const code = await new Promise(res => { beam.on('exit', c => res(c)); setTimeout(() => res('timeout'), 10000); });
check(code === 0, 'beam exits 0 after "stop" in the console (got ' + code + ')');
check(/stopped: keys and messages wiped/.test(beamOut), 'beam wiped its keys');
await waitFor(desk, "document.getElementById('banner').textContent.length > 0 && stopped", 'console shows that beam stopped');
await waitFor(phone, "document.getElementById('banner').hidden === false", 'phone notices that beam is gone', 15000);
check(readdirSync(inbox).every(f => !f.endsWith('.part')), 'no .part file left');

const ver = (await send('Browser.getVersion')).product;
ws.close();
chrome.kill();
await sleep(300);
try { rmSync(tmp, { recursive: true, force: true }); } catch (_) { /* Chrome may still hold its profile */ }
console.log(`browser: ${ver}: console page + phone page (390 px, not a secure context, no crypto.subtle): ` +
  `3 encrypted uploads (2.5 MiB, 3 chunks; UTF-8 name; PNG), AEAD download (3 MiB, 4 chunks) and one-time direct download, ` +
  `SHA-256 equal; texts both ways; console: blob: thumbnail, lightbox (Esc, backdrop), removal reaches the phone at once; ` +
  `focus resyncs the phone; ${nreq} requests, 0 console errors or warnings, 0 HTTP errors, 0 failed, ` +
  `0 outside the beam origin; CSP refused an injected inline script and a fetch to another site (${blockedOutside ? 'reported' : 'never reached the network'}); ` +
  `stop from the console wiped the keys (${checks} checks)`);
