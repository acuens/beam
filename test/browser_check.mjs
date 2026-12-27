// Headless Chrome against a real beam, through the DevTools protocol: the console page
// (http://127.0.0.1) and a phone page (http://beam.test, mapped to the loopback, so it is
// NOT a secure context and crypto.subtle is missing, as on a phone over LAN http).
// Real encrypted uploads, downloads and texts both ways; every console message, failed
// or non-local request is collected and must stay at zero.
//
//   node test/browser_check.mjs build/beam CHROME [SCREENSHOT_DIR]
//   bun test/browser_check.mjs build/beam.exe "C:/Program Files/Google/Chrome/Application/chrome.exe"
//
// Runs in Bun and in Node.js 22 or newer (the built-in WebSocket).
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

// A one-page PDF with a correct cross-reference table.
function pdf() {
  const text = 'BT /F1 24 Tf 40 70 Td (beam PDF preview) Tj ET';
  const objs = ['<< /Type /Catalog /Pages 2 0 R >>', '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
    `<< /Length ${text.length} >>\nstream\n${text}\nendstream`, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'];
  let out = '%PDF-1.4\n';
  const offs = [];
  objs.forEach((o, i) => { offs.push(out.length); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const xref = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + offs.map(o => String(o).padStart(10, '0') + ' 00000 n \n').join('');
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(out, 'latin1');
}
// One second of a 440 Hz tone, 8 kHz 16-bit mono WAV.
function wav(rate = 8000) {
  const data = Buffer.alloc(rate * 2);
  for (let i = 0; i < rate; i++) data.writeInt16LE(Math.round(8000 * Math.sin(2 * Math.PI * 440 * i / rate)), i * 2);
  const h = Buffer.alloc(44);
  h.write('RIFF', 0); h.writeUInt32LE(36 + data.length, 4); h.write('WAVE', 8); h.write('fmt ', 12);
  h.writeUInt32LE(16, 16); h.writeUInt16LE(1, 20); h.writeUInt16LE(1, 22); h.writeUInt32LE(rate, 24);
  h.writeUInt32LE(rate * 2, 28); h.writeUInt16LE(2, 32); h.writeUInt16LE(16, 34); h.write('data', 36);
  h.writeUInt32LE(data.length, 40);
  return Buffer.concat([h, data]);
}

const tmp = mkdtempSync(join(tmpdir(), 'beam-browser-'));
const inbox = join(tmp, 'inbox'), dl = join(tmp, 'downloads'), profile = join(tmp, 'profile');
for (const d of [inbox, dl, profile]) mkdirSync(d);
const files = {
  queued: join(tmp, 'queued 3MiB.bin'),
  photo: join(tmp, 'photo 2.5MiB.jpg'),
  zh: join(tmp, '手机笔记 ✓.txt'),
  drop: join(tmp, 'dropped-from-desktop.bin'),
  png: join(tmp, 'pixel 64.png'),
  pdf: join(tmp, 'paper.pdf'),
  wav: join(tmp, 'tone.wav'),
  bin: join(tmp, 'archive.bin')
};
writeFileSync(files.queued, randomBytes(3 * 1048576 + 4321));
writeFileSync(files.photo, randomBytes(2.5 * 1048576));
// the text preview must show this as text: no element, no script
const noteText = '这是手机上的笔记，经 beam_crypto.wasm 加密上传。\n<img src=x onerror="window.__pwn=1"><b>not bold</b>\n';
writeFileSync(files.zh, noteText);
writeFileSync(files.drop, randomBytes(700000));
writeFileSync(files.png, png(64, 64));
writeFileSync(files.pdf, pdf());
writeFileSync(files.wav, wav());
writeFileSync(files.bin, randomBytes(4096));

// ---- beam
const beam = spawn(resolve(beamPath), ['--bind', '127.0.0.1', '--no-open', '-o', inbox, '-t', '来自电脑的预置消息 ✓', files.queued],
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
// The tab not in front keeps its priority: Chrome gives its renderer the idle priority class,
// and on a busy computer the page then stood still for seconds.
const chrome = spawn(chromePath, ['--headless=new', '--disable-renderer-backgrounding',
  '--disable-background-timer-throttling', '--disable-backgrounding-occluded-windows', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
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
let nextId = 0, closing = false;
const pending = new Map(), listeners = [];
ws.onmessage = e => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) {
    const { res, rej } = pending.get(m.id);
    pending.delete(m.id);
    if (m.error) rej(new Error(m.error.message)); else res(m.result);
  } else for (const l of listeners) l(m);
};
// Without the connection every call still waiting, and every later one, would wait forever.
ws.onclose = e => {
  if (!closing) fail(`the DevTools connection closed (code ${e.code}${e.reason ? ', ' + e.reason : ''}) with ${pending.size} call(s) waiting`);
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
  const p = { name, sessionId, errors: [], requests: [], badStatus: [], failed: [], violations: [], encodings: new Map() };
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
    if (m.method === 'Network.responseReceived' && q.response.url.startsWith('http')) { // Content-Encoding per beam path
      const h = Object.fromEntries(Object.entries(q.response.headers).map(([k, v]) => [k.toLowerCase(), v]));
      p.encodings.set(new URL(q.response.url).pathname, h['content-encoding'] || '');
    }
    if (m.method === 'Network.loadingFailed' && !q.canceled) p.failed.push(`${q.errorText} ${q.type}`);
  });
  // maxPostDataSize: no request bodies in the events. A 1 MiB chunk of an upload made one so
  // large that the WebSocket of Node.js 24 closed the connection (1006).
  for (const [d, params] of [['Runtime.enable'], ['Log.enable'], ['Network.enable', { maxPostDataSize: 64 }], ['Page.enable']])
    await p.send(d, params);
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
async function setFiles(p, paths, id = 'file') {
  const { result } = await p.send('Runtime.evaluate', { expression: `document.getElementById('${id}')` });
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
check(await evaluate(phone, "getComputedStyle(document.getElementById('drop')).display === 'none' && getComputedStyle(document.getElementById('pick')).display === 'grid'"),
  'phone: the drop zone is hidden, the three pickers are shown');
check(await evaluate(phone, `(() => {
  const m = document.getElementById('file-media'), a = document.getElementById('file-any'), c = document.getElementById('file-cam');
  return m.accept === 'image/*,video/*' && m.multiple && !a.hasAttribute('accept') && a.multiple &&
    c.accept === 'image/*' && c.getAttribute('capture') === 'environment' && !c.multiple;
})()`), 'pickers: photos & videos (image/*,video/*, multiple), any file (no accept, multiple), camera (image/*, capture)');
check(await evaluate(phone, "[...document.querySelectorAll('#pick .pick-btn')].every(b => b.getBoundingClientRect().height >= 44 && b.getBoundingClientRect().right <= window.innerWidth)"),
  'pickers are at least 44 px high and inside the 390 px screen');
check(await evaluate(phone, "document.getElementById('drop').hidden === true && !!document.getElementById('host').hidden"), 'phone view keeps the console parts hidden');
await setFiles(phone, [files.photo], 'file-media');
await setFiles(phone, [files.zh], 'file-any');
await waitFor(phone, "document.querySelectorAll('#transfers .item-meta.ok').length === 2", 'both uploads acknowledged', 60000);
const up1 = readFileSync(join(inbox, 'photo 2.5MiB.jpg')), up2 = readFileSync(join(inbox, '手机笔记 ✓.txt'));
check(sha(up1) === sha(readFileSync(files.photo)) && sha(up2) === sha(readFileSync(files.zh)), 'uploaded files: SHA-256 equal');
check(/\b3\b/.test(await evaluate(phone, "[...document.querySelectorAll('#transfers .item')].find(li => li.textContent.includes('photo 2.5MiB.jpg')).querySelector('.item-meta').textContent")),
  'the 2.5 MiB upload reports 3 authenticated chunks');
await waitFor(desk, "document.querySelectorAll('#in .item-meta.ok').length === 2", 'console lists both received files');
check(await evaluate(desk, `[...document.querySelectorAll('#in .item-meta.ok')].some(e => e.textContent.includes('${sha(up1).slice(0, 16)}'))`),
  'console shows the SHA-256 of the received file');

// texts both ways
const t1 = '手机 → 电脑：验证码 BEAM_SECRET_CANARY_99417 ✓ 👋 https://example.org/?a=1&b=2';
await evaluate(phone, `document.getElementById('text').value = ${JSON.stringify(t1)}; document.getElementById('send-text').click(); true`);
await waitFor(desk, `[...document.querySelectorAll('#msgs .msg-text')].some(e => e.textContent === ${JSON.stringify(t1)})`, 'phone text on the console');
const t2 = '电脑 → 手机：金丝雀密码🐤九九四一七 🎉\n第二行';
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
await setFiles(phone, [files.png], 'file-cam');
await waitFor(phone, "document.querySelectorAll('#transfers .item-meta.ok').length === 3", 'PNG uploaded through the camera input');
await setFiles(phone, [files.pdf, files.wav, files.bin], 'file-any');
await waitFor(phone, "document.querySelectorAll('#transfers .item-meta.ok').length === 6", 'PDF, WAV and .bin uploaded through "Any file"', 60000);
for (const f of ['pixel 64.png', 'paper.pdf', 'tone.wav', 'archive.bin'])
  check(sha(readFileSync(join(inbox, f))) === sha(readFileSync(join(tmp, f))), `${f}: SHA-256 equal`);
await waitFor(desk, "[...document.querySelectorAll('#in img.thumb')].some(i => i.src.startsWith('blob:') && i.naturalWidth === 64)",
  'blob: thumbnail of the PNG on the console');
check(await evaluate(desk, "[...document.querySelectorAll('#in .item.has-thumb')].some(li => li.textContent.includes('pixel 64.png') && li.querySelector('.item-top .btn'))"),
  'thumbnail row with a View button');
await waitFor(desk, "(li => li.querySelector('svg.thumb.icon[data-kind=image]') && !li.querySelector('img'))([...document.querySelectorAll('#in .item')].find(li => li.textContent.includes('photo 2.5MiB.jpg')))",
  'a .jpg that does not decode: the image icon in place of a broken thumbnail');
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

const rowButtons = name => evaluate(desk, `(() => { const li = [...document.querySelectorAll('#in .item')].find(li => li.querySelector('.item-name').textContent === ${JSON.stringify(name)}); return li ? [...li.querySelectorAll('.item-top .btn')].map(b => b.textContent) : null; })()`);
await waitFor(desk, "document.querySelectorAll('#in .item-meta.ok').length === 6", 'console lists the six received files');
check(await evaluate(desk, "[...document.querySelectorAll('#in .item')].every(li => !li.querySelector('.item-meta.ok') || [...li.querySelectorAll('.item-top .btn')].some(b => /^(打开位置|Show in folder)$/.test(b.textContent)))"),
  'every completed received file has a Show in folder button');
const binButtons = JSON.stringify(await rowButtons('archive.bin'));
check(binButtons === JSON.stringify(['打开位置', '删除']) || binButtons === JSON.stringify(['Show in folder', 'Delete']),
  'an unknown .bin has Show in folder and Delete, no View: ' + binButtons);
for (const f of ['pixel 64.png', 'paper.pdf', 'tone.wav', '手机笔记 ✓.txt'])
  check((await rowButtons(f)).length === 3, `${f}: View, Show in folder and Delete`);
check(await evaluate(desk, "getComputedStyle(document.getElementById('pick')).display === 'none' && getComputedStyle(document.getElementById('drop')).display !== 'none'"),
  'console: the drop zone stays, no phone pickers');

// a 56×56 tile left of every received file: the PNG itself, a line icon (SVG elements) for the others
const tiles = await evaluate(desk, `[...document.querySelectorAll('#in .item')].map(li => {
  const t = li.querySelectorAll(':scope > .thumb'), r = t[0] && t[0].getBoundingClientRect();
  const label = t[0] && t[0].querySelector('text');
  return { name: li.querySelector('.item-name').textContent, n: t.length, tag: t[0] && t[0].tagName.toLowerCase(),
    kind: t[0] && t[0].dataset.kind, w: r && r.width, h: r && r.height, label: label ? label.textContent : '',
    cursor: t[0] && getComputedStyle(t[0]).cursor, left: li.querySelector('.item-main').getBoundingClientRect().left,
    ns: t[0] && t[0].namespaceURI };
})`);
const tile = name => tiles.find(t => t.name === name) || {};
check(tiles.length === 6 && tiles.every(t => t.n === 1 && t.w === 56 && t.h === 56), 'every received file has one 56×56 tile: ' + JSON.stringify(tiles.map(t => [t.name, t.w, t.h])));
check(new Set(tiles.map(t => t.left)).size === 1, 'names and status lines start at the same x on every row');
check(tile('pixel 64.png').tag === 'img', 'the decodable PNG keeps its img.thumb');
const want = { 'photo 2.5MiB.jpg': ['image', ''], 'paper.pdf': ['pdf', 'PDF'], 'tone.wav': ['audio', ''],
  '手机笔记 ✓.txt': ['text', ''], 'archive.bin': ['other', 'BIN'] };
for (const [name, [kind, label]] of Object.entries(want))
  check(tile(name).tag === 'svg' && tile(name).ns === 'http://www.w3.org/2000/svg' && tile(name).kind === kind && tile(name).label === label,
    `${name}: the ${kind} icon${label ? ` with "${label}"` : ''} (${JSON.stringify(tile(name))})`);
check(['paper.pdf', 'tone.wav', '手机笔记 ✓.txt', 'photo 2.5MiB.jpg'].every(n => tile(n).cursor === 'pointer') && tile('archive.bin').cursor === 'default',
  'icons that open a preview show a pointer; the .bin icon does not');
await desk.send('Page.bringToFront');
await shot(desk, 'console-light.png');
// a real mouse click on an icon opens the same lightbox as View
const clickTile = async name => {
  const r = await evaluate(desk, `(() => { const t = [...document.querySelectorAll('#in .item')].find(li => li.querySelector('.item-name').textContent === ${JSON.stringify(name)}).querySelector(':scope > .thumb');
    t.scrollIntoView({ block: 'center' }); const r = t.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
  for (const type of ['mousePressed', 'mouseReleased'])
    await desk.send('Input.dispatchMouseEvent', { type, x: r.x, y: r.y, button: 'left', clickCount: 1 });
};
const view = name => evaluate(desk, `[...document.querySelectorAll('#in .item')].find(li => li.querySelector('.item-name').textContent === ${JSON.stringify(name)}).querySelector('.item-top .btn').click(), true`);
const esc = async () => {
  for (const type of ['keyDown', 'keyUp'])
    await desk.send('Input.dispatchKeyEvent', { type, key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27, nativeVirtualKeyCode: 27 });
  await waitFor(desk, "document.getElementById('lightbox').hidden", 'Esc closes the lightbox');
};
// PDF: an <iframe src="blob:"> in the lightbox, removed on close; a double click opens one
await evaluate(desk, "{ const b = [...document.querySelectorAll('#in .item')].find(li => li.querySelector('.item-name').textContent === 'paper.pdf').querySelector('.item-top .btn'); b.click(); b.click(); } true");
await waitFor(desk, "!document.getElementById('lightbox').hidden && (document.querySelector('#lb-frame iframe.lb-pdf') || {}).src?.startsWith('blob:')", 'PDF in an iframe from a blob: URL');
await sleep(800);
check(await evaluate(desk, "document.querySelectorAll('#lb-frame iframe').length === 1"), 'a double click on View opens one PDF frame');
await shot(desk, 'console-pdf.png');
await esc();
check(await evaluate(desk, "document.querySelector('#lb-frame iframe') === null"), 'closing removes the PDF frame');
await clickTile('paper.pdf');
await waitFor(desk, "!document.getElementById('lightbox').hidden && (document.querySelector('#lb-frame iframe.lb-pdf') || {}).src?.startsWith('blob:')", 'a click on the PDF icon opens the PDF');
await esc();
await clickTile('手机笔记 ✓.txt');
await waitFor(desk, `!document.getElementById('lb-text').hidden && document.getElementById('lb-text').textContent === ${JSON.stringify(noteText)}`, 'a click on the text icon opens the text');
await esc();
await clickTile('tone.wav');
await waitFor(desk, "!document.getElementById('lb-audio').hidden && document.getElementById('lb-audio').src.startsWith('blob:')", 'a click on the audio icon opens the player');
await esc();
await clickTile('archive.bin');
await sleep(400);
check(await evaluate(desk, "document.getElementById('lightbox').hidden"), 'a click on the .bin icon opens nothing');
// text: shown with textContent, the HTML in it stays text
await view('手机笔记 ✓.txt');
await waitFor(desk, "!document.getElementById('lightbox').hidden && !document.getElementById('lb-text').hidden", 'text in the lightbox');
check(await evaluate(desk, `document.getElementById('lb-text').textContent === ${JSON.stringify(noteText)} && document.getElementById('lb-text').children.length === 0 && window.__pwn === undefined`),
  'text preview: exact content, no element created from it, no script run');
await esc();
// audio: <audio src="blob:">, stopped and emptied on close
await view('tone.wav');
await waitFor(desk, "!document.getElementById('lb-audio').hidden && document.getElementById('lb-audio').src.startsWith('blob:') && document.getElementById('lb-audio').readyState >= 1",
  'audio in the lightbox, metadata loaded');
check(await evaluate(desk, "Math.abs(document.getElementById('lb-audio').duration - 1) < 0.05"), 'the WAV plays as 1 s of audio');
await esc();
check(await evaluate(desk, "document.getElementById('lb-audio').paused && !document.getElementById('lb-audio').hasAttribute('src') && document.getElementById('lb-audio').hidden"),
  'closing stops the audio and drops its source');

// removed on the console: gone from the phone at once, nothing left behind on the console
await phone.send('Page.bringToFront');
await evaluate(desk, "[...document.querySelectorAll('#out .item .btn')].forEach(b => b.click()); true");
await waitFor(phone, "document.querySelectorAll('#out .item').length === 0 && !document.getElementById('out-empty').hidden",
  'the phone\'s list empties (#out-empty visible) after the console removed both files', 10000);
// the console redraws from its own long poll (a background tab here): wait for it as well
await waitFor(desk, "document.querySelectorAll('#out .item').length === 0 && document.querySelectorAll('#transfers .item').length === 0",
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
await waitFor(desk, "[getComputedStyle(document.body).backgroundColor, getComputedStyle(document.querySelector('.sheet')).backgroundColor, getComputedStyle(document.querySelector('.title')).color].join(' / ') === 'rgb(11, 13, 14) / rgb(17, 19, 21) / rgb(240, 238, 232)'",
  'dark theme once the transitions end: page #0b0d0e, sheet #111315, text #f0eee8');
await shot(desk, 'console-dark.png');

// the page, its style, script and the WASM came gzip compressed (Accept-Encoding from Chrome)
const gzipped = p => Object.fromEntries(['/', '/style.css', '/theme.js', '/app.js', '/beam_crypto.wasm'].map(path => [path, p.encodings.get(path)]));
for (const p of [desk, phone])
  check(Object.values(gzipped(p)).every(e => e === 'gzip'), `${p.name}: Content-Encoding gzip for the page, style, scripts and WASM: ${JSON.stringify(gzipped(p))}`);

// ======== v1.1.0: the theme from the first frame, pages, deletion, files deleted on disk ========
// ======== v1.1.0: the theme from the first frame, pages, deletion, files deleted on disk ========

// ---- the theme before the first paint (theme.js), transitions frozen until app.js lifts no-anim.
// An early script records the root at the insertion of <body> and at the first animation frame.
const earlyProbe = `(() => {
  window.__frames = []; window.__csp = [];
  document.addEventListener('securitypolicyviolation', e => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));
  const snap = when => {
    const d = document.documentElement, cs = getComputedStyle(d), b = document.body;
    window.__frames.push({ when, theme: d.getAttribute('data-theme'), noAnim: d.classList.contains('no-anim'),
      bg: cs.backgroundColor, scheme: cs.colorScheme, bodyTransition: b ? getComputedStyle(b).transitionDuration : '' });
  };
  new MutationObserver((ms, o) => { if (document.body) { snap('body'); o.disconnect(); } })
    .observe(document, { childList: true, subtree: true });
  requestAnimationFrame(() => snap('frame1'));
})();`;
await phone.send('Page.bringToFront'); // animation frames run in the front tab
await phone.send('Page.addScriptToEvaluateOnNewDocument', { source: earlyProbe });
const themeStart = async (url, stored, what) => { // url null: reload (a refresh)
  await evaluate(phone, `localStorage.setItem('acuens_card_theme', ${JSON.stringify(stored)}); true`);
  const errs = phone.errors.length;
  if (url) await phone.send('Page.navigate', { url });
  else await phone.send('Page.reload', { ignoreCache: true });
  await waitFor(phone, "typeof ver !== 'undefined' && ver > 0 && document.readyState === 'complete' && !document.documentElement.classList.contains('no-anim')",
    `${what}: page ready, no-anim lifted`);
  const r = await evaluate(phone, `({ frames: window.__frames, csp: window.__csp, theme: document.documentElement.dataset.theme,
    bg: getComputedStyle(document.documentElement).backgroundColor, body: getComputedStyle(document.body).transitionDuration,
    hash: location.hash })`);
  check(phone.errors.length === errs && r.csp.length === 0, `${what}: no CSP violation, no console error: ${JSON.stringify(r.csp)} ${phone.errors.slice(errs)}`);
  return r;
};
const darkBg = 'rgb(11, 13, 14)', lightBg = 'rgb(241, 237, 229)';
let r = await themeStart(null, 'dark', 'dark saved, page refreshed');
check(r.frames.length >= 2 && r.frames.every(f => f.theme === 'dark' && f.noAnim && f.bg === darkBg && f.scheme === 'dark'),
  'dark saved: data-theme="dark", html #0b0d0e, color-scheme dark and no-anim from the first frame: ' + JSON.stringify(r.frames));
check(r.frames.filter(f => f.bodyTransition).every(f => /^0s(, 0s)*$/.test(f.bodyTransition)),
  'no transition runs while the page first paints (no-anim): ' + JSON.stringify(r.frames.map(f => f.bodyTransition)));
check(r.theme === 'dark' && r.bg === darkBg && /0\.16s/.test(r.body) && r.hash === '#k=' + k,
  `after load: still dark, html #0b0d0e, transitions back (${r.body}), the #k= fragment intact`);
await shot(phone, 'phone-dark-start.png');
r = await themeStart(`http://beam.test:${port}/?theme=light#k=${k}`, 'dark', '?theme=light over a saved dark');
check(r.frames.every(f => f.theme === 'light' && f.bg === lightBg && f.scheme === 'light' && f.noAnim) && r.hash === '#k=' + k,
  '?theme=light wins over the saved theme from the first frame; the fragment intact: ' + JSON.stringify(r.frames));
r = await themeStart(phoneUrl, 'blue', 'a saved value that is no theme');
check(r.frames.every(f => f.theme === 'light' && f.bg === lightBg), 'anything but dark or light starts light: ' + JSON.stringify(r.frames));
check(await evaluate(phone, "localStorage.getItem('acuens_card_theme') === 'light'"), 'and is saved back as light');
check(await evaluate(desk, `location.hash === '#k=${k}&host=' + H64`), 'the console URL keeps its #k=...&host=... fragment');
const themeNote = 'dark from the first frame (data-theme, html #0b0d0e, color-scheme, no-anim, 0 s transitions), ?theme= first, an unknown value light, fragment intact';

// ---- pages: 10 a page, newest first; the page survives the long poll; emptied, it steps back
const info = (p, key) => evaluate(p, `document.querySelector('#pg-${key} .pager-info') ? document.querySelector('#pg-${key} .pager-info').textContent : ''`);
const pageRe = (p, t, n) => new RegExp(`^(第 ${p} / ${t} 页 · 共 ${n} 项|Page ${p} / ${t} · ${n} items)$`);
const turn = (p, key, dir) => evaluate(p, `document.querySelectorAll('#pg-${key} .btn')[${dir > 0 ? 1 : 0}].click(), true`);
await desk.send('Page.bringToFront');
const msgsBefore = await evaluate(phone, 'msgs.length');
for (let i = 1; i <= 15; i++) {
  await evaluate(desk, `document.getElementById('text').value = 'page test ${i}'; document.getElementById('send-text').click(); true`);
  await waitFor(desk, `msgs.some(m => m.text === 'page test ${i}') && !document.getElementById('send-text').disabled`, `console message ${i}`);
}
const total = msgsBefore + 15;
await phone.send('Page.bringToFront');
await waitFor(phone, `msgs.length === ${total} && document.querySelectorAll('#msgs .item').length === 10 && !document.getElementById('pg-msgs').hidden`,
  `phone: ${total} messages, 10 shown, a page bar`);
check(pageRe(1, 2, total).test(await info(phone, 'msgs')) && await evaluate(phone,
  "document.querySelector('#msgs .msg-text').textContent === 'page test 15' && document.querySelectorAll('#pg-msgs .btn')[0].disabled && !document.querySelectorAll('#pg-msgs .btn')[1].disabled"),
  `messages page 1 of 2, newest first, Prev disabled: ${await info(phone, 'msgs')}`);
await turn(phone, 'msgs', 1);
check(pageRe(2, 2, total).test(await info(phone, 'msgs')) && await evaluate(phone,
  `document.querySelectorAll('#msgs .item').length === ${total - 10} && document.querySelectorAll('#pg-msgs .btn')[1].disabled && [...document.querySelectorAll('#msgs .msg-text')].pop().textContent === '来自电脑的预置消息 ✓'`),
  `page 2: the ${total - 10} oldest, Next disabled: ${await info(phone, 'msgs')}`);
await shot(phone, 'phone-messages-page2.png');
// a new message reaches the phone by its long poll while it shows page 2: it stays there
await evaluate(desk, "document.getElementById('text').value = 'page test 16'; document.getElementById('send-text').click(); true");
await waitFor(phone, `msgs.length === ${total + 1}`, 'the new message reaches the phone');
check(await evaluate(phone, 'pages.msgs') === 2 && pageRe(2, 2, total + 1).test(await info(phone, 'msgs')),
  `a long poll with a new message leaves the phone on page 2: ${await info(phone, 'msgs')}`);
// the phone deletes every message of page 2 (Delete, no dialog): back on page 1, never an empty page
let deleted = 0;
for (let guard = 0; guard < 20 && await evaluate(phone, 'pages.msgs') === 2; guard++) {
  const n = await evaluate(phone, 'msgs.length');
  await evaluate(phone, "[...document.querySelectorAll('#msgs .item')][0].querySelector('.acts .btn:last-child').click(), true");
  await waitFor(phone, `msgs.length === ${n - 1}`, 'a message deleted from the phone');
  deleted++;
  check(await evaluate(phone, "document.querySelectorAll('#msgs .item').length > 0"), 'never an empty page');
}
check(deleted === total + 1 - 10 && await evaluate(phone, "pages.msgs === 1 && document.querySelectorAll('#msgs .item').length === 10 && document.getElementById('pg-msgs').hidden"),
  `page 2 emptied (${deleted} deletions): page 1, 10 messages, no page bar at 10`);
await waitFor(desk, 'msgs.length === 10', 'the console drops the deleted messages too (msg_ids)');
check(await evaluate(desk, "!msgs.some(m => m.text === '来自电脑的预置消息 ✓')"), 'the console no longer lists them');

// ---- 11 files for the phone from the console: 10 + 1, in the order they were queued
const outs = [];
for (let i = 1; i <= 11; i++) {
  const f = join(tmp, `out-${String(i).padStart(2, '0')}.txt`);
  writeFileSync(f, `file ${i} for the phone\n`);
  outs.push(f);
}
await setFiles(desk, outs);
await waitFor(phone, "outFiles.length === 11 && document.querySelectorAll('#out .item').length === 10 && !document.getElementById('pg-out').hidden",
  'phone: 11 files to download, 10 shown, a page bar', 60000);
check(await evaluate(phone, "document.querySelector('#out .item-name').textContent === 'out-01.txt'") && pageRe(1, 2, 11).test(await info(phone, 'out')),
  'files to download: queued order, page 1 of 2');
await turn(phone, 'out', 1);
check(await evaluate(phone, "[...document.querySelectorAll('#out .item-name')].map(e => e.textContent).join() === 'out-11.txt'"), 'page 2: the 11th');
await desk.send('Page.bringToFront');
for (let guard = 0; guard < 5 && await evaluate(desk, 'outFiles.length') > 0; guard++) {
  const n = await evaluate(desk, 'outFiles.length');
  await evaluate(desk, "[...document.querySelectorAll('#out .item .btn')].forEach(b => b.click()); true");
  await waitFor(desk, `outFiles.length < ${n}`, 'the console removes a page of files');
  await waitFor(desk, `outFiles.length === ${Math.max(0, n - 10)}`, 'the whole page removed');
}
await waitFor(phone, "outFiles.length === 0 && document.getElementById('pg-out').hidden && pages.out === 1", 'the phone\'s list empties, no page bar');

// ---- 12 images from the phone: the console pages them and fetches thumbnails page by page
const pngs = [];
for (let i = 1; i <= 12; i++) {
  const f = join(tmp, `pg-${String(i).padStart(2, '0')}.png`);
  writeFileSync(f, png(10 + i, 10 + i));
  pngs.push(f);
}
await phone.send('Page.bringToFront');
await setFiles(phone, pngs, 'file-any');
await waitFor(phone, 'transfers.length === 12 && transfers.every(t => t.done)', '12 images uploaded', 60000);
check(await evaluate(phone, "document.querySelectorAll('#transfers .item').length === 10 && !document.getElementById('pg-transfers').hidden && !document.getElementById('transfers-tools').hidden"),
  'phone transfers: 10 a page, a page bar, Clear done');
await evaluate(phone, "document.getElementById('clear-done').click(), true");
check(await evaluate(phone, "transfers.length === 0 && document.querySelectorAll('#transfers .item').length === 0 && document.getElementById('pg-transfers').hidden && document.getElementById('transfers-tools').hidden"),
  'Clear done empties the finished transfers, page bar and button hidden');
await desk.send('Page.bringToFront');
await waitFor(desk, "pngNames.every(n => inFiles.some(f => f.name === n && f.st === 'ok'))".replace('pngNames', JSON.stringify(pngs.map(f => f.split(/[\\/]/).pop()))),
  'the 12 images reach the console');
// (while they arrived one by one, each was on page 1 for a while: its thumbnail was due then)
// the console opened afresh with all of them there fetches the thumbnails of page 1 alone
const reqFrom = desk.requests.length;
await desk.send('Page.reload', { ignoreCache: true });
await waitFor(desk, "typeof ver !== 'undefined' && ver > 0 && inFiles.length > 0", 'console reloaded');
const nIn = await evaluate(desk, 'inFiles.length');
await waitFor(desk, `inFiles.every(f => f.st === 'ok') && document.querySelectorAll('#in .item').length === 10 && !document.getElementById('pg-in').hidden`,
  `console: ${nIn} received files, 10 shown`);
await waitFor(desk, "[...document.querySelectorAll('#in img.thumb')].filter(i => i.naturalWidth > 0).length === 10", 'the 10 thumbnails of page 1 load');
await sleep(500);
const ids = await evaluate(desk, 'Object.fromEntries(inFiles.map(f => [f.name, f.id]))');
const fetched = id => desk.requests.slice(reqFrom).filter(u => u.endsWith(`/api/host/in/${id}`)).length;
check(['pg-01.png', 'pg-02.png'].every(n => fetched(ids[n]) === 0) && ['pg-03.png', 'pg-12.png'].every(n => fetched(ids[n]) === 1),
  'thumbnails are fetched for page 1 only, each once: ' + JSON.stringify(['pg-01.png', 'pg-02.png', 'pg-03.png', 'pg-12.png'].map(n => fetched(ids[n]))));
check(pageRe(1, Math.ceil(nIn / 10), nIn).test(await info(desk, 'in')), 'received files: page 1 bar ' + await info(desk, 'in'));
await turn(desk, 'in', 1);
await waitFor(desk, "['pg-01.png', 'pg-02.png'].every(n => [...document.querySelectorAll('#in .item')].some(li => li.querySelector('.item-name').textContent === n && (li.querySelector('img.thumb') || {}).naturalWidth > 0))",
  'page 2: the thumbnails of pg-01 and pg-02 load now');
check(fetched(ids['pg-01.png']) === 1 && fetched(ids['pg-02.png']) === 1, 'fetched once, when their page is shown');
await shot(desk, 'console-received-page2.png');
// a new upload while the console shows page 2: it stays on page 2
writeFileSync(join(tmp, 'late.txt'), 'late\n');
await setFiles(phone, [join(tmp, 'late.txt')], 'file-any');
await waitFor(desk, `inFiles.length === ${nIn + 1}`, 'the new file reaches the console');
check(await evaluate(desk, 'pages.in') === 2, 'a long poll with a new file leaves the console on page 2');
// Delete in the console: a first press only asks ("Delete?"), the second deletes on disk
const row = name => `[...document.querySelectorAll('#in .item')].find(li => li.querySelector('.item-name').textContent === ${JSON.stringify(name)})`;
const victim = await evaluate(desk, `(${row('pg-01.png')} ? 'pg-01.png' : ${row('pg-02.png')} ? 'pg-02.png' : '')`);
check(victim, 'an image on page 2 to delete');
await evaluate(desk, `${row(victim)}.querySelector('.item-top .btn:last-child').click(), true`);
check(await evaluate(desk, `/^(确认删除？|Delete\\?)$/.test(${row(victim)}.querySelector('.item-top .btn:last-child').textContent)`) &&
  existsSync(join(inbox, victim)), 'Delete pressed once: "Delete?", the file still there');
await evaluate(desk, `${row(victim)}.querySelector('.item-top .btn:last-child').click(), true`);
await waitFor(desk, `!inFiles.some(f => f.name === ${JSON.stringify(victim)}) && !${row(victim)}`, 'the second press deletes it from the list');
check(!existsSync(join(inbox, victim)), `${victim} is deleted from the inbox`);
// deleted by hand on disk: off the console's list within 2 s
const byHand = victim === 'pg-01.png' ? 'pg-02.png' : 'pg-01.png';
rmSync(join(inbox, byHand));
const t0 = Date.now();
await waitFor(desk, `!inFiles.some(f => f.name === ${JSON.stringify(byHand)}) && !${row(byHand)}`, 'a file deleted by hand leaves the list', 3000);
const handSecs = (Date.now() - t0) / 1000;
check(handSecs < 2.5, `deleted on disk: gone from the console in ${handSecs.toFixed(2)} s`);
// a file shown in the lightbox, deleted on disk: the lightbox closes by itself, its image freed
await evaluate(desk, "openLightbox(inFiles.find(f => f.name === 'pg-03.png')), true");
await waitFor(desk, "!document.getElementById('lightbox').hidden && document.getElementById('lb-name').textContent === 'pg-03.png' && document.getElementById('lb-img').naturalWidth === 13",
  'pg-03.png in the lightbox');
const lbUrl = await evaluate(desk, 'lb.url');
rmSync(join(inbox, 'pg-03.png'));
await waitFor(desk, "document.getElementById('lightbox').hidden && lb === null && !inFiles.some(f => f.name === 'pg-03.png')", 'the lightbox closes when its file is deleted on disk', 3000);
check(await evaluate(desk, `!document.getElementById('lb-img').hasAttribute('src') && ![...inPreviews.values()].some(p => p.url === ${JSON.stringify(lbUrl)})`),
  'its image is released (no src, no cached blob: URL)');
const v110 = `${themeNote}; pages of 10 for messages (${total + 1}), files to download (11), received files (${nIn + 1}) and transfers (12, Clear done), ` +
  `kept across long polls, stepping back when emptied, thumbnails fetched page by page; ${deleted} messages deleted from the phone reached the console; ` +
  `Delete asks once then deletes; deleted on disk: off the list in ${handSecs.toFixed(2)} s; the lightbox of a deleted file closes`;

// ---- everything observed in normal use
const pages = [desk, phone];
const errors = pages.flatMap(p => p.errors.map(e => `${p.name}: ${e}`));
const bad = pages.flatMap(p => p.badStatus.map(e => `${p.name}: ${e}`));
const failed = pages.flatMap(p => p.failed.map(e => `${p.name}: ${e}`));
// Chrome's own PDF viewer (a component extension inside the browser, no network) renders the
// PDF preview; anything else that is not the beam origin, blob: or data: is an outside request.
const PDF_VIEWER = 'chrome-extension://mhjfbmdgcfjbbpaeojofohoefgiehjai/';
const internal = pages.flatMap(p => p.requests.filter(u => u.startsWith(PDF_VIEWER)));
const outside = pages.flatMap(p => p.requests.filter(u => !(allowedOrigins.some(o => u.startsWith(o + '/')) || u.startsWith('blob:') || u.startsWith('data:') || u === 'about:blank' || u.startsWith(PDF_VIEWER))));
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
// the pages showed every text in full; the terminal got its number, side and size, never the text
for (const piece of ['来自电脑的预置消息', 'BEAM_SECRET_CANARY_99417', '验证码', '金丝雀', '九九四一七', '第二行', 'page test'])
  check(!beamOut.includes(piece), `no text in the terminal: ${piece}`);
const textLines = beamOut.split(/\r?\n/).filter(l => /^\d\d:\d\d:\d\d  text/.test(l)).map(l => l.slice(10));
for (const [from, t] of [['phone', t1], ['console', t2], ['console', 'page test 16']])
  check(textLines.some(l => new RegExp(`^text #\\d+ from ${from} \\(${Buffer.byteLength(t)} bytes\\)$`).test(l)),
    `the terminal has "text #N from ${from} (${Buffer.byteLength(t)} bytes)"`);
check(textLines.every(l => /^text #\d+ (from (phone|console) \(\d+ bytes\)|deleted from (phone|console))$/.test(l)) &&
  textLines.length === 2 + 16 + deleted, `every line about a text is metadata only (${textLines.length}): ${textLines}`);
await waitFor(desk, "document.getElementById('banner').textContent.length > 0 && stopped", 'console shows that beam stopped');
await waitFor(phone, "document.getElementById('banner').hidden === false", 'phone notices that beam is gone', 15000);
check(readdirSync(inbox).every(f => !f.endsWith('.part')), 'no .part file left');

const ver = (await send('Browser.getVersion')).product;
closing = true;
ws.close();
chrome.kill();
await sleep(300);
try { rmSync(tmp, { recursive: true, force: true }); } catch (_) { /* Chrome may still hold its profile */ }
console.log(`browser: ${ver}: console page + phone page (390 px, not a secure context, no crypto.subtle): ` +
  `phone pickers (photos & videos, any file, camera); 6 encrypted uploads through them (JPG 2.5 MiB, UTF-8 TXT, PNG from the camera input, ` +
  `PDF, WAV, .bin), AEAD download (3 MiB, 4 chunks) and one-time direct download, SHA-256 equal; texts both ways; ` +
  `console: a 56×56 tile on every received file (the PNG's blob: thumbnail; SVG icons for the broken JPG, PDF, WAV, TXT, .bin), ` +
  `image / PDF / text / audio lightbox from View and from the icons (Esc, backdrop), Show in folder on every file, removal reaches the phone at once; ` +
  `page, style, scripts and WASM sent with Content-Encoding: gzip; ` +
  `focus resyncs the phone; ${nreq} requests, 0 console errors or warnings, 0 HTTP errors, 0 failed, ` +
  `0 outside the beam origin (${internal.length} load(s) of Chrome's built-in PDF viewer); CSP refused an injected inline script and a fetch to another site (${blockedOutside ? 'reported' : 'never reached the network'}); ` +
  `stop from the console wiped the keys; v1.1.0: ${v110}; v1.1.1: every text shown in full in the pages, none in the terminal ` +
  `(${textLines.length} lines with number, side and bytes) (${checks} checks)`);
