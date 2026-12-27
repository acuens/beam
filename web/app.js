// acuens/beam web page: the phone view and the computer's console (with the host
// token in the URL fragment). Every payload is sealed and opened by beam_crypto.wasm
// (ChaCha20-Poly1305, pure C, no imports); see docs/PROTOCOL.md.
'use strict';

const CHUNK = 1048576;
const DIRECT_MIN = 128 * 1048576;
const TEXT_MAX = 1048576;
const P2C = 1, C2P = 2;
const KIND = { TEXT: 1, UPLOAD: 2, STATE: 3, TICKET: 4 };

const $ = id => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();

const COPY = {
  zh: {
    themeDark: '深色', themeLight: '浅色',
    modeAead: 'ChaCha20-Poly1305', modePlain: '明文局域网',
    hostTitle: '电脑 ↔ 手机，局域网直连',
    scanHint: '手机连上同一个网络（或让电脑连手机热点），用相机扫码打开，不用装 App。二维码里带着本次会话的密钥，别给不相干的人看。',
    ipLabel: '本机局域网地址（点一下即切换二维码）',
    phoneUrl: '手机地址',
    inboxLabel: '收到的文件保存在',
    phoneTitle: '在手机和电脑之间直接传',
    phoneLead: '文件、照片、视频、文字和链接，只走局域网，不经过任何云端。',
    hSend: '传文件给电脑', hSendHost: '发文件给手机',
    dropMain: '点这里选择文件', dropMainHost: '把文件拖到这里，或点击选择',
    dropSub: '可多选：相册原图、视频、文档', dropSubHost: '放进「等待手机下载」列表，手机上点一下就能下载',
    hText: '文字 / 链接互传',
    textHint: '输入或粘贴文字、链接、验证码……',
    sendText: '发送给电脑', sendTextHost: '发送给手机',
    clipSend: '读取电脑剪贴板发给手机',
    hOut: '从电脑下载', hOutHost: '等待手机下载',
    directLabel: '直连极速流（超大文件）：用一次性链接走普通 HTTP 流，不在浏览器内存里解密，内容不加密。超过 128 MB 的文件默认这样下载。',
    outEmpty: '电脑这边还没有放文件。', outEmptyHost: '还没有文件：拖入文件，或用 beam 文件名 启动。',
    hIn: '来自手机', inEmpty: '还没有收到文件。',
    hSecurity: '安全说明',
    secProtects: '防得住：同一网络里的路人扫描和越权访问（每个请求都要用二维码里的密钥签名，且只能用一次）；被动抓包窃听：文件内容、文件名和文字都经 ChaCha20-Poly1305 端到端加密，密钥只在二维码里，从不经过网络。没有云端、没有账号、不连任何外部网站，停止后不留记录。',
    secLimits: '防不住：这个网页本身是通过普通 http:// 送到手机上的，同一局域网里能主动篡改流量的人（中间人）可以换掉网页脚本；也防不住已经被攻破的电脑或手机。内容高度敏感时，请让电脑连手机热点直连，或只在信任的私有网络里使用。',
    plainBanner: '明文模式（--plain）：文件和文字没有加密，同一网络里的人能看到内容。请求仍需密钥签名。',
    stop: '安全停止服务',
    footNote: '纯 C99 单文件程序与零导入的 WebAssembly 加密模块，页面不发出任何外部请求。',
    waiting: '排队中', preparing: '准备中',
    cancel: '取消', cancelled: '已取消', remove: '移除', download: '下载', again: '再次下载',
    upDone: '已送达，{n} 块全部通过认证', upDonePlain: '已送达（明文）', upDoneHost: '已加入，等待手机下载',
    failed: '失败：{e}',
    dlRun: '解密中', dlDone: '已保存，{n} 块全部通过认证', dlDirect: '直连下载已交给浏览器', dlBig: '大文件：直连',
    copy: '复制', copied: '已复制', copyFail: '复制失败，请长按文字手动复制',
    toClip: '写入电脑剪贴板', clipDone: '已写入电脑剪贴板', clipEmpty: '电脑剪贴板里没有文字', noClip: '这台电脑上读不到剪贴板',
    fromPhone: '手机', fromPc: '电脑',
    inRecv: '接收中', inOk: '已保存 · SHA-256 {h}…', inFail: '失败，临时文件已删除',
    noKey: '这个页面要通过扫码（或命令行打印的控制台链接）打开：地址里没有会话密钥。',
    badKey: '地址里的密钥不完整，请重新扫码。',
    noWasm: '这个浏览器不支持 WebAssembly，无法进行加密传输。',
    selftestFail: '加密模块自检失败，已停止。',
    offline: '连不上电脑：beam 可能已经停止，或者手机换了网络。正在重试……',
    stopped: 'beam 已停止，会话密钥已抹除。可以关闭这个页面了。',
    authFail: '密钥不对或已失效（beam 每次启动都会换新密钥），请重新扫码。',
    stopConfirm: '停止 beam？未完成的传输会被删除，密钥会被抹除。',
    tooLarge: '文字超过 1 MiB，发不了', sendFail: '发送失败：{e}', tagFail: '数据认证失败，已丢弃', truncated: '数据不完整，已丢弃',
    view: '查看',
    openTab: '新标签打开',
    close: '关闭',
    openFolder: '打开文件夹',
    folderFail: '打不开收件文件夹',
    previewFail: '无法显示这张图片',
    previewGone: '这个文件已经不在收件文件夹里了',
    pickMedia: '照片 / 视频',
    pickAny: '其他文件',
    pickCam: '拍照',
    reveal: '打开位置',
    revealFail: '打不开文件所在的文件夹',
    tooBigPreview: '文件太大，不在浏览器里预览：请点「打开位置」，用本机程序打开',
    playFail: '浏览器播放不了这个文件：请点「打开位置」，用本机播放器打开',
    previewChanged: '这个文件在收件文件夹里被改动过：请点「打开位置」查看',
    del: '删除', delConfirm: '确认删除？',
    delChanged: '这个文件收到后在磁盘上被改动过，没有删除',
    delBusy: '还在接收中，不能删除', delFail: '删除失败',
    clearDone: '清除已完成',
    prev: '← 上一页', next: '下一页 →', pageInfo: '第 {p} / {t} 页 · 共 {n} 项'
  },
  en: {
    themeDark: 'Dark', themeLight: 'Light',
    modeAead: 'ChaCha20-Poly1305', modePlain: 'Plain LAN',
    hostTitle: 'Computer ↔ phone, over the local network',
    scanHint: 'Put the phone on the same network (or this computer on the phone\'s hotspot) and scan with the camera: no app to install. The QR code carries this session\'s key, so keep it to yourself.',
    ipLabel: 'Addresses of this computer (tap to switch the QR code)',
    phoneUrl: 'Phone address',
    inboxLabel: 'Received files are saved in',
    phoneTitle: 'Straight between this phone and the computer',
    phoneLead: 'Files, photos, videos, texts and links, over the local network only, through no cloud.',
    hSend: 'Send files to the computer', hSendHost: 'Send files to the phone',
    dropMain: 'Tap to choose files', dropMainHost: 'Drop files here, or click to choose',
    dropSub: 'Several at once: original photos, videos, documents', dropSubHost: 'They go to "Waiting for the phone"; one tap on the phone downloads them',
    hText: 'Texts and links',
    textHint: 'Type or paste a text, a link, a code…',
    sendText: 'Send to the computer', sendTextHost: 'Send to the phone',
    clipSend: 'Send this computer\'s clipboard',
    hOut: 'From the computer', hOutHost: 'Waiting for the phone',
    directLabel: 'Direct stream (very large files): a one-time link and a plain HTTP stream, not decrypted in the browser\'s memory, not encrypted. Files over 128 MB use it by default.',
    outEmpty: 'Nothing from the computer yet.', outEmptyHost: 'No files yet: drop some here, or start with beam FILE.',
    hIn: 'From the phone', inEmpty: 'Nothing received yet.',
    hSecurity: 'What this protects',
    secProtects: 'Protects against: people on the same network probing or using this service (every request is signed with the key from the QR code, and works once), and passive sniffing: file contents, file names and texts are end-to-end encrypted with ChaCha20-Poly1305, and the key is only in the QR code, never sent over the network. No cloud, no account, no outside website; nothing is kept after it stops.',
    secLimits: 'Does not protect against: this page itself reaches the phone over plain http://, so someone on the local network who can actively tamper with traffic (a man in the middle) could replace its script; nor against a computer or phone that is already compromised. For very sensitive content, put the computer on the phone\'s hotspot, or use a private network you trust.',
    plainBanner: 'Plain mode (--plain): files and texts are NOT encrypted; others on this network can read them. Requests are still signed.',
    stop: 'Stop beam safely',
    footNote: 'A single-file pure C99 program and a WebAssembly crypto module with zero imports; this page makes no outside requests.',
    waiting: 'Waiting', preparing: 'Preparing',
    cancel: 'Cancel', cancelled: 'Cancelled', remove: 'Remove', download: 'Download', again: 'Download again',
    upDone: 'Delivered, all {n} chunk(s) authenticated', upDonePlain: 'Delivered (plain)', upDoneHost: 'Added, waiting for the phone',
    failed: 'Failed: {e}',
    dlRun: 'Decrypting', dlDone: 'Saved, all {n} chunk(s) authenticated', dlDirect: 'Direct download handed to the browser', dlBig: 'Large file: direct',
    copy: 'Copy', copied: 'Copied', copyFail: 'Could not copy: long-press the text to copy it',
    toClip: 'To the computer\'s clipboard', clipDone: 'In the computer\'s clipboard', clipEmpty: 'The clipboard holds no text', noClip: 'No clipboard on this computer',
    fromPhone: 'Phone', fromPc: 'Computer',
    inRecv: 'Receiving', inOk: 'Saved · SHA-256 {h}…', inFail: 'Failed, temporary file deleted',
    noKey: 'Open this page by scanning the QR code (or with the console link the command prints): the session key is missing from the address.',
    badKey: 'The key in the address is incomplete: scan again.',
    noWasm: 'This browser has no WebAssembly, so it cannot encrypt.',
    selftestFail: 'The crypto module failed its self-test; stopped.',
    offline: 'Cannot reach the computer: beam may have stopped, or the phone changed networks. Retrying…',
    stopped: 'beam has stopped and wiped the session keys. You can close this page.',
    authFail: 'Wrong or expired key (beam makes a new one each time it starts): scan again.',
    stopConfirm: 'Stop beam? Unfinished transfers are deleted and the keys wiped.',
    tooLarge: 'The text is over 1 MiB', sendFail: 'Not sent: {e}', tagFail: 'Authentication failed, data dropped', truncated: 'Incomplete data, dropped',
    view: 'View',
    openTab: 'Open in new tab',
    close: 'Close',
    openFolder: 'Open folder',
    folderFail: 'Could not open the inbox folder',
    previewFail: 'Could not show this image',
    previewGone: 'The file is no longer in the inbox folder',
    pickMedia: 'Photos & videos',
    pickAny: 'Any file',
    pickCam: 'Take photo',
    reveal: 'Show in folder',
    revealFail: 'Could not show the file in its folder',
    tooBigPreview: 'Too large to preview in the browser: use Show in folder and open it with an app',
    playFail: 'The browser cannot play this file: use Show in folder and open it with a player',
    previewChanged: 'The file was changed in the inbox folder: use Show in folder to see it',
    del: 'Delete', delConfirm: 'Delete?',
    delChanged: 'Changed on disk since it was received: not deleted',
    delBusy: 'Still receiving: cannot delete', delFail: 'Could not delete',
    clearDone: 'Clear done',
    prev: '← Prev', next: 'Next →', pageInfo: 'Page {p} / {t} · {n} items'
  }
};

// ---- session: the key travels only in the URL fragment, which is never sent ----
const frag = new URLSearchParams(location.hash.slice(1));
const K64 = frag.get('k') || '';
const H64 = frag.get('host') || '';
const isHost = H64.length > 0;

function initialState() {
  const q = new URLSearchParams(location.search);
  let saved = {};
  try {
    saved = { lang: localStorage.getItem('acuens_card_lang'), theme: localStorage.getItem('acuens_card_theme') };
  } catch (_) { /* storage disabled */ }
  const navLang = (navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';
  const pick = (v, ok) => ok.includes(v) ? v : null;
  return {
    lang: pick(q.get('lang'), ['zh', 'en']) || pick(saved.lang, ['zh', 'en']) || navLang,
    theme: pick(q.get('theme'), ['light', 'dark']) || pick(saved.theme, ['light', 'dark']) || 'light'
  };
}
const ui = initialState();

function t(key, vars) {
  const c = COPY[ui.lang];
  let s = (isHost && c[key + 'Host']) || c[key] || COPY.en[key] || key;
  if (vars) for (const k of Object.keys(vars)) s = s.split('{' + k + '}').join(String(vars[k]));
  return s;
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}

function button(label, cls, onClick) {
  const b = el('button', cls || 'btn small', label);
  b.type = 'button';
  b.addEventListener('click', onClick);
  return b;
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

function fmtSize(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : String(n)) + ' ' + u[i];
}

function speedText(done, total, t0) {
  const s = Math.max((performance.now() - t0) / 1000, 0.001);
  return `${fmtSize(done)} / ${fmtSize(total)} · ${fmtSize(Math.round(done / s))}/s`;
}

// ---- base64url, hex, randomness ----
function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  try {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
    return Uint8Array.from(bin, c => c.charCodeAt(0));
  } catch (_) {
    return null;
  }
}

function randHex(n) {
  return Array.from(crypto.getRandomValues(new Uint8Array(n)), b => b.toString(16).padStart(2, '0')).join('');
}

function hexBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(2 * i, 2), 16);
  return out;
}

// ---- beam_crypto.wasm ----
let w = null;
const mem = () => new Uint8Array(w.memory.buffer);
const io = () => w.beam_wasm_io();
let mode = 'aead';
let clockOffset = 0;
let stopped = false;

function sealMsg(kind, bytes) {
  if (mode === 'plain') return bytes;
  const p = io(), m = mem();
  m.set(crypto.getRandomValues(new Uint8Array(12)), p);
  m.set(bytes, p + 12);
  const n = w.beam_wasm_seal_msg(P2C, kind, bytes.length);
  if (n < 0) throw new Error('seal');
  return mem().slice(p, p + n);
}

function openMsg(kind, bytes) {
  if (mode === 'plain') return bytes;
  const p = io();
  mem().set(bytes, p);
  const n = w.beam_wasm_open_msg(C2P, kind, bytes.length);
  if (n < 0) throw new Error(t('tagFail'));
  return mem().slice(p + 12, p + 12 + n);
}

// X-Beam-Auth = HMAC-SHA256(k_auth, method "\n" target "\n" nonce), nonce = server time "-" 64 random bits
function authHeaders(method, target) {
  const nonce = Math.round(Date.now() + clockOffset) + '-' + randHex(8);
  const s = enc.encode(method + '\n' + target + '\n' + nonce);
  const p = io();
  mem().set(s, p);
  if (w.beam_wasm_auth(s.length) !== 32) throw new Error('auth');
  const h = { 'X-Beam-Nonce': nonce, 'X-Beam-Auth': b64url(mem().slice(p, p + 32)) };
  if (isHost) h['X-Beam-Host'] = H64;
  return h;
}

async function syncClock() {
  const t0 = Date.now();
  const r = await fetch('/api/hello', { cache: 'no-store' });
  const j = await r.json();
  clockOffset = j.now - (t0 + Date.now()) / 2;
  mode = j.mode === 'plain' ? 'plain' : 'aead';
}

async function api(method, target, body, extra, signal) {
  for (let attempt = 0; ; attempt++) {
    const headers = Object.assign(authHeaders(method, target), extra || {});
    const r = await fetch(target, { method, headers, body, cache: 'no-store', signal });
    if (r.status === 401 && attempt === 0) {
      const e = await r.clone().json().catch(() => ({}));
      if (e.err === 'clock' || e.err === 'replay') {
        await syncClock();
        continue;
      }
    }
    return r;
  }
}

async function httpError(r) {
  const e = new Error(await errOf(r));
  e.status = r.status;
  return e;
}

async function errOf(r) {
  try {
    const j = await r.json();
    return j.err || String(r.status);
  } catch (_) {
    return String(r.status);
  }
}

// POST with upload progress (XMLHttpRequest), one retry after a clock resync.
function xhrPost(target, body, onProgress, holder, extra) {
  const once = () => new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    if (holder) holder.xhr = x;
    x.open('POST', target);
    const h = Object.assign(authHeaders('POST', target), extra || {});
    for (const k of Object.keys(h)) x.setRequestHeader(k, h[k]);
    if (onProgress) x.upload.addEventListener('progress', e => onProgress(e.loaded));
    x.addEventListener('load', () => resolve({ status: x.status, text: x.responseText }));
    x.addEventListener('error', () => reject(new Error('network')));
    x.addEventListener('abort', () => reject(new Error(t('cancelled'))));
    x.send(body);
  });
  return once().then(async res => {
    if (res.status === 401 && /"(clock|replay)"/.test(res.text)) {
      await syncClock();
      return once();
    }
    return res;
  });
}

const errText = res => {
  try { return JSON.parse(res.text).err || String(res.status); } catch (_) { return String(res.status); }
};

// ---- banner ----
let bannerKind = null;
let flashTimer = 0;
function banner(text, kind, cls) {
  const b = $('banner');
  bannerKind = text ? kind || 'error' : null;
  b.hidden = !text;
  b.textContent = text || '';
  b.className = 'banner' + (cls ? ' ' + cls : '');
}

function flash(text) {
  if (bannerKind && bannerKind !== 'flash') return;
  banner(text, 'flash', 'info');
  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => { if (bannerKind === 'flash') banner(null); }, 4000);
}

// ---- pages: 10 entries a page under every list that grows; a page bar only past 10.
// The page each list is on survives the long poll's redraws; it is only clamped, so a
// deleted last entry of a page shows the page before it, never an empty one.
const PAGE_SIZE = 10;
const pages = { msgs: 1, out: 1, in: 1, transfers: 1 };
const pagers = {};
const redraw = { msgs: () => renderMsgs(), out: () => renderOut(true), in: () => renderIn(true), transfers: () => renderTransfers() };

function pageOf(key, items) {
  const total = Math.max(1, Math.ceil(items.length / PAGE_SIZE));
  pages[key] = Math.min(Math.max(1, pages[key]), total);
  const nav = $('pg-' + key);
  nav.hidden = items.length <= PAGE_SIZE;
  if (!nav.hidden) {
    let p = pagers[key];
    if (!p) { // built once and updated in place: no flicker
      const turn = d => { pages[key] += d; redraw[key](); };
      p = pagers[key] = { prev: button('', 'btn small', () => turn(-1)), info: el('span', 'pager-info tnum'),
        next: button('', 'btn small', () => turn(1)) };
      nav.append(p.prev, p.info, p.next);
    }
    p.prev.textContent = t('prev');
    p.next.textContent = t('next');
    p.prev.disabled = pages[key] <= 1;
    p.next.disabled = pages[key] >= total;
    p.info.textContent = t('pageInfo', { p: pages[key], t: total, n: items.length });
  }
  return items.slice((pages[key] - 1) * PAGE_SIZE, pages[key] * PAGE_SIZE);
}

// ---- language and theme, shared with acuens.github.io ----
function renderChrome() {
  document.documentElement.lang = ui.lang === 'zh' ? 'zh-CN' : 'en';
  document.documentElement.setAttribute('data-theme', ui.theme);
  for (const e of document.querySelectorAll('[data-t]')) e.textContent = t(e.dataset.t);
  for (const e of document.querySelectorAll('[data-tp]')) e.placeholder = t(e.dataset.tp);
  $('btn-zh').classList.toggle('active', ui.lang === 'zh');
  $('btn-en').classList.toggle('active', ui.lang === 'en');
  $('btn-theme').textContent = ui.theme === 'light' ? t('themeDark') : t('themeLight');
  try {
    localStorage.setItem('acuens_card_lang', ui.lang);
    localStorage.setItem('acuens_card_theme', ui.theme);
  } catch (_) { /* storage disabled */ }
  renderBadge();
  renderMsgs();
  renderOut(true);
  for (const it of transfers) {
    if (it.status) it.meta.textContent = it.status();
    if (!it.done) it.btn.textContent = t('cancel');
  }
  renderTransfers();
  renderIn();
  if (isHost) renderIps();
}

function renderBadge() {
  const b = $('mode-badge');
  b.textContent = mode === 'plain' ? t('modePlain') : t('modeAead');
  b.classList.toggle('plain', mode === 'plain');
  if (mode === 'plain' && w && !stopped && (!bannerKind || bannerKind === 'plain')) banner(t('plainBanner'), 'plain');
}

// ---- sending files: phone to computer (encrypted), console to the outgoing list ----
const queue = [];
const transfers = [];
let pumping = false;

// Status lines are functions, so that a change of language rewrites them.
function setStatus(it, fn) {
  it.status = fn;
  it.meta.textContent = fn();
}

function transferItem(name, size) {
  const it = { size, cancelled: false, xhr: null, stream: 0 };
  it.li = el('li', 'item');
  it.bar = el('div', 'bar');
  const top = el('div', 'item-top');
  top.append(el('span', 'item-name', name));
  it.btn = button(t('cancel'), 'btn small', () => {
    it.cancelled = true;
    if (it.xhr) it.xhr.abort();
  });
  top.append(it.btn);
  it.meta = el('div', 'item-meta tnum');
  setStatus(it, () => `${fmtSize(size)} · ${t('waiting')}`);
  it.li.append(it.bar, top, it.meta);
  transfers.push(it);
  renderTransfers();
  return it;
}

// Newest first, 10 a page; each row is a live element (progress updates it in place).
function renderTransfers() {
  const ul = $('transfers');
  const rows = pageOf('transfers', [...transfers].reverse()).map(it => it.li);
  if (rows.length !== ul.children.length || rows.some((li, i) => ul.children[i] !== li)) {
    ul.textContent = '';
    ul.append(...rows);
  }
  $('transfers-tools').hidden = !transfers.some(it => it.done);
}

// "Clear done": finished, cancelled and failed rows go; queued and running ones stay.
function clearDone() {
  for (let i = transfers.length - 1; i >= 0; i--) if (transfers[i].done) transfers.splice(i, 1);
  renderTransfers();
}

function progress(it, done, t0) {
  it.bar.style.width = (it.size ? Math.min(100, done * 100 / it.size) : 100).toFixed(1) + '%';
  it.status = null;
  it.meta.textContent = speedText(done, it.size, t0);
}

function finish(it, fn, ok) {
  it.btn.remove();
  it.done = true;
  setStatus(it, fn);
  it.meta.className = 'item-meta tnum ' + (ok ? 'ok' : 'bad');
  if (ok) it.bar.style.width = '100%';
  else it.bar.style.width = '0';
  $('transfers-tools').hidden = false;
}

function enqueue(files) {
  if (!w || stopped) return;
  for (const f of files) queue.push({ file: f, it: transferItem(f.name, f.size) });
  pump();
}

async function pump() {
  if (pumping) return;
  pumping = true;
  while (queue.length && !stopped) {
    const { file, it } = queue.shift();
    if (it.cancelled) {
      finish(it, () => t('cancelled'), false);
      continue;
    }
    try {
      if (isHost) await hostAdd(file, it);
      else await upload(file, it);
    } catch (e) {
      finish(it, () => it.cancelled ? t('cancelled') : t('failed', { e: e.message }), false);
      if (it.stream) api('POST', `/api/up/${it.stream}/cancel`).catch(() => {});
    }
  }
  pumping = false;
}

async function upload(file, it) {
  const name = enc.encode(file.name);
  const meta = new Uint8Array(12 + name.length);
  const dv = new DataView(meta.buffer);
  dv.setUint32(0, file.size % 4294967296, true);
  dv.setUint32(4, Math.floor(file.size / 4294967296), true);
  const salt = crypto.getRandomValues(new Uint8Array(4));
  meta.set(salt, 8);
  meta.set(name, 12);
  const saltU32 = new DataView(salt.buffer).getUint32(0, true);
  setStatus(it, () => `${fmtSize(file.size)} · ${t('preparing')}`);
  const r = await api('POST', '/api/up', sealMsg(KIND.UPLOAD, meta));
  if (!r.ok) throw new Error(await errOf(r));
  const { stream, chunks } = await r.json();
  it.stream = stream;
  const t0 = performance.now();
  let sent = 0;
  // Reads and seals chunk i (1 MiB at most): memory stays bounded whatever the file size.
  const prepare = async i => {
    const start = i * CHUNK;
    const plain = new Uint8Array(await file.slice(start, Math.min(file.size, start + CHUNK)).arrayBuffer());
    if (mode === 'plain') return plain;
    const p = io();
    mem().set(plain, p);
    const n = w.beam_wasm_seal_chunk(P2C, stream, i, i === chunks - 1 ? 1 : 0, saltU32, plain.length);
    if (n < 0) throw new Error('seal');
    const body = new Uint8Array(4 + n);
    new DataView(body.buffer).setUint32(0, plain.length, true);
    body.set(mem().subarray(p, p + n), 4);
    plain.fill(0);
    return body;
  };
  let next = prepare(0);
  for (let i = 0; i < chunks; i++) {
    const body = await next;
    if (it.cancelled) throw new Error(t('cancelled'));
    next = i + 1 < chunks ? prepare(i + 1) : null;
    if (next) next.catch(() => {});
    const plainLen = mode === 'plain' ? body.length : body.length - 20;
    const res = await xhrPost(`/api/up/${stream}/${i}`, body,
      loaded => progress(it, sent + loaded * plainLen / Math.max(body.length, 1), t0), it);
    if (res.status !== 200) throw new Error(errText(res));
    sent += plainLen;
    progress(it, sent, t0);
  }
  it.stream = 0;
  finish(it, () => `${fmtSize(file.size)} · ${mode === 'plain' ? t('upDonePlain') : t('upDone', { n: chunks })}`, true);
}

async function hostAdd(file, it) {
  const t0 = performance.now();
  const res = await xhrPost('/api/host/add', file, loaded => progress(it, loaded, t0), it,
    { 'X-Beam-Name': encodeURIComponent(file.name) });
  if (res.status !== 200) throw new Error(errText(res));
  // the file is now listed under "Waiting for the phone": no second, finished row up here
  transfers.splice(transfers.indexOf(it), 1);
  renderTransfers();
}

// ---- downloads: computer to phone ----
let outFiles = [];
const dls = new Map(); // file id -> { busy, text, ok, bad }
const outMeta = new Map();
let outSig = '';

function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

async function aeadDownload(f, st) {
  const r = await api('GET', `/api/dl/${f.id}`);
  if (!r.ok) throw await httpError(r);
  const sid = Number(r.headers.get('X-Beam-Stream'));
  const salt = hexBytes(r.headers.get('X-Beam-Salt') || '');
  const size = Number(r.headers.get('X-Beam-Size'));
  if (salt.length !== 4 || !Number.isSafeInteger(size)) throw new Error('header');
  const saltU32 = new DataView(salt.buffer).getUint32(0, true);
  const chunks = Math.max(1, Math.ceil(size / CHUNK));
  const reader = r.body.getReader();
  const parts = [];
  const t0 = performance.now();
  let acc = new Uint8Array(CHUNK + 20 + 65536), have = 0, idx = 0, got = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (have + value.length > acc.length) {
      const bigger = new Uint8Array(Math.max(acc.length * 2, have + value.length));
      bigger.set(acc.subarray(0, have));
      acc = bigger;
    }
    acc.set(value, have);
    have += value.length;
    // frames: u32le(plain_len) || ciphertext || tag; each one is opened as soon as it is complete
    while (have >= 4) {
      const plen = acc[0] | acc[1] << 8 | acc[2] << 16 | acc[3] * 16777216;
      if (plen > CHUNK || idx >= chunks) throw new Error(t('truncated'));
      const need = 4 + plen + 16;
      if (have < need) break;
      const p = io();
      mem().set(acc.subarray(4, need), p);
      if (w.beam_wasm_open_chunk(C2P, sid, idx, idx === chunks - 1 ? 1 : 0, saltU32, plen + 16) !== plen) {
        reader.cancel().catch(() => {});
        throw new Error(t('tagFail'));
      }
      parts.push(mem().slice(p, p + plen));
      idx++;
      got += plen;
      acc.copyWithin(0, need, have);
      have -= need;
      st.text = () => `${t('dlRun')} · ${speedText(got, size, t0)}`;
      renderOutStates();
    }
  }
  if (idx !== chunks || have !== 0 || got !== size) throw new Error(t('truncated'));
  saveBlob(new Blob(parts, { type: 'application/octet-stream' }), f.name);
  return chunks;
}

async function directDownload(f) {
  const r = await api('POST', `/api/dl/${f.id}/ticket`);
  if (!r.ok) throw await httpError(r);
  const tok = dec.decode(openMsg(KIND.TICKET, new Uint8Array(await r.arrayBuffer())));
  if (!/^[0-9a-f]{32}$/.test(tok)) throw new Error('ticket');
  const a = document.createElement('a');
  a.href = `/d/${tok}/${encodeURIComponent(f.name)}`;
  a.download = f.name;
  document.body.append(a);
  a.click();
  a.remove();
}

async function download(f) {
  const old = dls.get(f.id);
  if (old && old.busy) return;
  const st = { busy: true, text: () => t('dlRun') };
  dls.set(f.id, st);
  renderOutStates();
  try {
    if (mode === 'plain' || $('direct').checked || f.size > DIRECT_MIN) {
      await directDownload(f);
      st.text = () => t('dlDirect');
    } else {
      const n = await aeadDownload(f, st);
      st.text = () => `${fmtSize(f.size)} · ${t('dlDone', { n })}`;
      st.ok = true;
    }
  } catch (e) {
    st.text = () => t('failed', { e: e.message });
    st.bad = true;
    if (e.status === 410) kickPoll(); // removed on the computer a moment ago
  }
  st.busy = false;
  renderOutStates();
}

function renderOut(force) {
  const sig = JSON.stringify(outFiles) + ui.lang + pages.out;
  if (!force && sig === outSig) return;
  outSig = sig;
  for (const id of [...dls.keys()]) if (!outFiles.some(f => f.id === id)) dls.delete(id);
  const ul = $('out');
  ul.textContent = '';
  outMeta.clear();
  $('out-empty').hidden = outFiles.length > 0;
  for (const f of pageOf('out', outFiles)) { // in the order they were queued
    const li = el('li', 'item');
    const top = el('div', 'item-top');
    top.append(el('span', 'item-name', f.name));
    if (isHost) {
      top.append(button(t('remove'), 'btn small', () => api('POST', `/api/host/del/${f.id}`).catch(() => {})));
    } else {
      top.append(button(t('download'), 'btn small primary', () => download(f)));
    }
    const meta = el('div', 'item-meta tnum', fmtSize(f.size) + (!isHost && f.size > DIRECT_MIN ? ' · ' + t('dlBig') : ''));
    outMeta.set(f.id, { meta, base: meta.textContent });
    li.append(top, meta);
    ul.append(li);
  }
  renderOutStates();
}

function renderOutStates() {
  for (const [id, m] of outMeta) {
    const st = dls.get(id);
    m.meta.textContent = st ? st.text() : m.base;
    m.meta.className = 'item-meta tnum' + (st && st.ok ? ' ok' : st && st.bad ? ' bad' : '');
  }
}

// ---- received files (console): previews through /api/host/in/<id>, Show in folder ----
let inFiles = [];
let inSig = '';
// The server's inline allow-list by kind, with the largest file the browser previews.
const KINDS = [
  { kind: 'image', re: /\.(png|jpe?g|webp|gif|bmp|avif|ico)$/i, type: /^image\//, max: Infinity },
  { kind: 'video', re: /\.(mp4|m4v|webm|mov|ogv)$/i, type: /^video\//, max: 128 * 1048576 },
  { kind: 'audio', re: /\.(mp3|m4a|wav|ogg|flac|aac)$/i, type: /^audio\//, max: 64 * 1048576 },
  { kind: 'pdf', re: /\.pdf$/i, type: /^application\/pdf$/, max: 64 * 1048576 },
  { kind: 'text', re: /\.(txt|md|log|json|csv|ya?ml|toml|ini|conf|c|h|py|js|ts|css|sh)$/i, type: /^text\/plain\b/, max: 2 * 1048576 }
];
const THUMB_AUTO = 25 * 1048576; // larger images load only when asked
const THUMB_KEEP = 40; // images kept as blob: URLs, the least recently shown dropped first
const inPreviews = new Map(); // image id -> { url, promise, failed, img }, least recently used first
let lb = null; // the lightbox's content: { id, kind, url, own, shared }
let lbSeq = 0;
let lbReturn = null;
let delArm = { id: 0, until: 0 }; // a Delete pressed once on a saved file: pressed again to delete

const kindOf = f => (f.st === 'ok' && KINDS.find(k => k.re.test(f.name))) || null;

// The received file as a Blob, refused unless its type is the one of its kind.
async function fetchIn(f, k) {
  const r = await api('GET', `/api/host/in/${f.id}`);
  if (!r.ok) {
    const e = await httpError(r);
    if (r.status === 410) kickPoll(); // gone from the inbox: the server dropped it, fetch the list now
    throw e;
  }
  const blob = await r.blob();
  if (!k.type.test(blob.type)) throw new Error('type');
  return blob;
}

function previewEntry(id) {
  let p = inPreviews.get(id);
  if (p) inPreviews.delete(id); // to the end: the most recently used
  else p = { url: '', promise: null, failed: false, broken: false, img: null, fail: null };
  inPreviews.set(id, p);
  return p;
}

// An image as a blob: URL, fetched once with the console's credentials (thumbnail and lightbox).
function preview(f) {
  const p = previewEntry(f.id);
  if (p.url) return Promise.resolve(p.url);
  if (!p.promise) {
    p.failed = false;
    p.promise = (async () => {
      const blob = await fetchIn(f, KINDS[0]);
      if (inPreviews.get(f.id) !== p || stopped) return ''; // dropped meanwhile
      p.url = URL.createObjectURL(blob);
      if (p.img) p.img.src = p.url;
      return p.url;
    })().catch(e => {
      p.failed = true;
      if (p.fail) p.fail();
      throw e;
    }).finally(() => { p.promise = null; });
  }
  return p.promise;
}

// Frees the images of files no longer listed (all of them without `keep`), then, past
// THUMB_KEEP, the least recently shown ones that are neither on screen nor in the lightbox.
function dropPreviews(keep, shown) {
  for (const [id, p] of inPreviews) {
    if (keep && keep.has(id)) continue;
    if (p.url) URL.revokeObjectURL(p.url);
    inPreviews.delete(id);
  }
  for (const [id, p] of inPreviews) {
    if (inPreviews.size <= THUMB_KEEP) break;
    if ((shown && shown.has(id)) || (lb && lb.id === id)) continue;
    if (p.url) URL.revokeObjectURL(p.url);
    inPreviews.delete(id);
  }
}

// Shows a received file in the page: <img>, <video>, <audio>, a PDF in an <iframe>, or text
// set with textContent (never parsed as HTML). Video, audio, PDF and text are fetched for the
// lightbox only and released when it closes.
async function openLightbox(f) {
  const k = kindOf(f);
  if (!k) return;
  if (f.size > k.max) {
    flash(t('tooBigPreview'));
    return;
  }
  const seq = ++lbSeq; // the last click wins: an earlier fetch that ends later is dropped
  let url = '', text = '';
  try {
    if (k.kind === 'image') url = await preview(f);
    else {
      const blob = await fetchIn(f, k);
      if (k.kind === 'text') text = await blob.text();
      url = URL.createObjectURL(blob);
    }
  } catch (e) {
    if (seq === lbSeq) flash(e.message === 'changed' ? t('previewChanged') : e.status === 404 || e.status === 410 ? t('previewGone') : t('previewFail'));
    return;
  }
  // stopped, a later click, or the file left the list while it was being fetched
  if (!url || stopped || seq !== lbSeq || !inFiles.some(x => x.id === f.id)) {
    if (url && k.kind !== 'image') URL.revokeObjectURL(url);
    return;
  }
  closeLightbox(); // never two at once
  lb = { id: f.id, kind: k.kind, url, own: k.kind !== 'image', shared: false };
  if (k.kind === 'image') {
    $('lb-img').src = url;
    $('lb-img').alt = f.name;
    $('lb-img').hidden = false;
  } else if (k.kind === 'video' || k.kind === 'audio') {
    const m = $(k.kind === 'video' ? 'lb-video' : 'lb-audio');
    m.src = url;
    m.hidden = false;
  } else if (k.kind === 'pdf') {
    const frame = el('iframe', 'lb-pdf');
    frame.title = f.name;
    frame.src = url;
    $('lb-frame').append(frame);
    $('lb-frame').hidden = false;
  } else {
    $('lb-text').textContent = text;
    $('lb-text').hidden = false;
  }
  $('lb-name').textContent = f.name;
  $('lb-size').textContent = fmtSize(f.size);
  lbReturn = document.activeElement;
  $('lightbox').hidden = false;
  $('lb-close').focus();
}

function closeLightbox() {
  if ($('lightbox').hidden) return;
  $('lightbox').hidden = true;
  for (const id of ['lb-video', 'lb-audio']) { // stop sound and picture at once
    const m = $(id);
    m.pause();
    m.removeAttribute('src');
    m.load();
    m.hidden = true;
  }
  $('lb-img').removeAttribute('src');
  $('lb-img').hidden = true;
  $('lb-text').textContent = '';
  $('lb-text').hidden = true;
  $('lb-frame').textContent = ''; // removes the PDF frame
  $('lb-frame').hidden = true;
  if (lb && lb.own) {
    const url = lb.url;
    // a copy opened in another tab may still read it for a while
    if (lb.shared) setTimeout(() => URL.revokeObjectURL(url), 600000);
    else URL.revokeObjectURL(url);
  }
  lb = null;
  if (lbReturn && lbReturn.isConnected) lbReturn.focus();
  lbReturn = null;
}

// Selects the file in Explorer / Finder (its folder on Linux). The server uses its own path.
async function revealIn(f) {
  const r = await api('POST', `/api/host/in/${f.id}/reveal`).catch(() => null);
  if (r && r.ok) return;
  const e = r ? await errOf(r) : '';
  if (r && r.status === 410) kickPoll();
  flash(e === 'changed' ? t('previewChanged') : r && (r.status === 404 || r.status === 410) ? t('previewGone') : t('revealFail'));
}

// Delete on a received file: one press removes a failed entry; a saved file asks first
// (the button reads "Delete?" for 4 s, even across redraws) and is deleted on the second.
function inDelButton(f) {
  const armed = () => delArm.id === f.id && Date.now() < delArm.until;
  const show = () => {
    const on = armed();
    b.textContent = on ? t('delConfirm') : t('del');
    b.classList.toggle('danger', on);
    b.classList.toggle('confirm', on);
    if (on) setTimeout(() => { if (b.isConnected) show(); }, delArm.until - Date.now() + 50);
  };
  const b = button('', 'btn small', async () => {
    if (f.st === 'ok' && !armed()) {
      delArm = { id: f.id, until: Date.now() + 4000 };
      show();
      return;
    }
    delArm = { id: 0, until: 0 };
    b.disabled = true;
    const r = await api('POST', `/api/host/in/${f.id}/del`).catch(() => null);
    const e = r && !r.ok ? await errOf(r) : '';
    if (r && (r.ok || r.status === 404)) { // deleted, or already gone: off the list at once
      inFiles = inFiles.filter(x => x.id !== f.id);
      renderIn(true);
    } else {
      flash(e === 'changed' ? t('delChanged') : e === 'busy' ? t('delBusy') : t('delFail'));
      b.disabled = false;
      show();
    }
    kickPoll();
  });
  show();
  return b;
}

// ---- the 56×56 tile left of every received file: the image itself, or a line icon of
// its kind built from SVG elements (never parsed from markup)
const SVG_NS = 'http://www.w3.org/2000/svg';
const ICON_KINDS = [
  ['image', /\.(png|jpe?g|webp|gif|bmp|avif|ico)$/i],
  ['video', /\.(mp4|m4v|webm|mov|ogv|mkv|avi)$/i],
  ['audio', /\.(mp3|m4a|wav|ogg|flac|aac)$/i],
  ['pdf', /\.pdf$/i],
  ['text', /\.(txt|md|log|json|csv|ya?ml|toml|ini|conf|c|h|py|js|ts|css|sh)$/i],
  ['archive', /\.(zip|tar|gz|tgz|7z|rar|bz2|xz)$/i]
];
const DOC = 'M9 4h10l6 6v18H9zM19 4v6h6'; // a page with a folded corner, on a 32×32 grid
// [element, attributes] per kind; class "f" fills with the line colour, "a" with the accent
const ICON_SHAPES = {
  image: [['rect', { x: 4, y: 7, width: 24, height: 18, rx: 2.5 }], ['path', { d: 'M4.5 22l7-7 5.5 5.5 3.5-3.5 7 7' }],
    ['circle', { cx: 21.5, cy: 12.5, r: 2 }]],
  video: [['rect', { x: 4, y: 7, width: 24, height: 18, rx: 3 }], ['path', { d: 'M9 7v18M23 7v18' }],
    ['path', { class: 'f', d: 'M14 12.5v7l5.5-3.5z' }]],
  audio: [['path', { d: 'M12 22.5V9.5l12-2.5v13' }], ['circle', { class: 'f', cx: 9.5, cy: 22.5, r: 2.75 }],
    ['circle', { class: 'f', cx: 21.5, cy: 20, r: 2.75 }]],
  pdf: [['path', { d: DOC }], ['rect', { class: 'a', x: 5, y: 16, width: 17, height: 8.5, rx: 1.5 }]],
  text: [['path', { d: DOC + 'M12.5 15h9M12.5 19h9M12.5 23h6' }]],
  archive: [['path', { d: 'M5 10.5l11-5 11 5v11l-11 5-11-5zM5 10.5l11 5 11-5M16 15.5v11M10.5 8l11 5' }]],
  other: [['path', { d: DOC }]]
};

function svgEl(tag, attrs, parent) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  if (parent) parent.append(e);
  return e;
}

function fileIcon(f, open) {
  const kind = (ICON_KINDS.find(([, re]) => re.test(f.name)) || ['other'])[0];
  const s = svgEl('svg', { class: 'thumb icon', viewBox: '0 0 32 32', width: 56, height: 56, 'aria-hidden': 'true' });
  s.dataset.kind = kind;
  for (const [tag, attrs] of ICON_SHAPES[kind]) svgEl(tag, attrs, s);
  // PDF on an accent tag; any other format its upper-case extension, at most 4 characters
  const dot = f.name.lastIndexOf('.');
  const ext = dot > 0 ? f.name.slice(dot + 1) : '';
  const label = kind === 'pdf' ? 'PDF' : kind === 'other' && /^[a-z0-9]{1,4}$/i.test(ext) ? ext.toUpperCase() : '';
  if (label) {
    if (kind === 'other') svgEl('rect', { class: 'f', x: 5, y: 16, width: label.length > 3 ? 20 : 17, height: 8.5, rx: 1.5 }, s);
    svgEl('text', { x: label.length > 3 ? 15 : 13.5, y: 22.3, 'text-anchor': 'middle', class: label.length > 3 ? 'small' : '' }, s)
      .textContent = label;
  }
  if (open) s.addEventListener('click', open);
  else s.classList.add('still');
  return s;
}

function tile(f, k) {
  const open = k ? () => openLightbox(f) : null;
  if (k && k.kind === 'image' && f.size <= THUMB_AUTO) {
    const p = previewEntry(f.id);
    if (!p.failed && !p.broken) {
      const img = el('img', 'thumb');
      img.alt = '';
      img.width = 56;
      img.height = 56;
      img.addEventListener('click', open);
      // not a decodable image after all, or not fetched: the image icon takes its place
      const fail = () => {
        p.broken = p.broken || !p.failed;
        if (img.isConnected) img.replaceWith(fileIcon(f, open));
      };
      img.addEventListener('error', fail);
      p.img = img;
      p.fail = fail;
      if (p.url) img.src = p.url;
      else if (!p.promise) preview(f).catch(() => {});
      return img;
    }
  }
  return fileIcon(f, open); // other kinds, and images too large to load by themselves
}

function renderIn(force) {
  if (!isHost) return;
  const sig = JSON.stringify(inFiles) + ui.lang + pages.in;
  if (!force && sig === inSig) return; // nothing changed: no redraw, no flicker
  inSig = sig;
  // deleted here, deleted on disk or with its folder: a preview of it closes, its image is freed
  if (lb && !inFiles.some(f => f.id === lb.id && f.st === 'ok')) closeLightbox();
  const ul = $('in');
  ul.textContent = '';
  $('in-empty').hidden = inFiles.length > 0;
  const shown = pageOf('in', [...inFiles].reverse()); // newest first; thumbnails for this page only
  dropPreviews(new Set(inFiles.map(f => f.id)), new Set(shown.map(f => f.id)));
  for (const f of shown) {
    const li = el('li', 'item');
    const bar = el('div', 'bar');
    const main = el('div', 'item-main');
    const top = el('div', 'item-top');
    top.append(el('span', 'item-name', f.name));
    const meta = el('div', 'item-meta tnum');
    if (f.st === 'ok') {
      // "<size> · Saved · SHA-256 <digest>…": the digest alone is a technical field
      const [before, after] = t('inOk', { h: '\u0000' }).split('\u0000');
      meta.append(`${fmtSize(f.size)} · ${before}`, el('span', 'mono', f.sha.slice(0, 16)), after || '');
      meta.classList.add('ok');
    } else if (f.st === 'fail') {
      meta.textContent = t('inFail');
      meta.classList.add('bad');
    } else {
      meta.textContent = `${t('inRecv')} · ${fmtSize(f.got)} / ${fmtSize(f.size)}`;
      bar.style.width = (f.size ? f.got * 100 / f.size : 0).toFixed(1) + '%';
    }
    li.append(bar);
    const k = kindOf(f);
    li.classList.add('has-thumb');
    li.append(tile(f, k));
    if (k) top.append(button(t('view'), 'btn small', () => openLightbox(f)));
    if (f.st === 'ok') top.append(button(t('reveal'), 'btn small', () => revealIn(f)));
    if (f.st !== 'recv') top.append(inDelButton(f));
    main.append(top, meta);
    li.append(main);
    ul.append(li);
  }
}

// ---- texts ----
let msgs = [];
async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (_) { /* fall back below */ }
  // http:// on the LAN is not a secure context: the older selection + execCommand path
  const ta = el('textarea', 'offscreen');
  ta.value = text;
  ta.setAttribute('readonly', '');
  document.body.append(ta);
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
  ta.value = ''; // do not leave the text in a detached node
  ta.remove();
  return ok;
}

// Deleted for both sides (the phone's and the console's lists follow msg_ids). No dialog:
// a message already deleted elsewhere (404) or a failure just resyncs the list.
async function delMsg(id) {
  const r = await api('POST', `/api/msg/${id}/del`).catch(() => null);
  if (r && (r.ok || r.status === 404)) {
    msgs = msgs.filter(x => x.id !== id);
    renderMsgs();
  }
  kickPoll();
}

function renderMsgs() {
  const ul = $('msgs');
  ul.textContent = '';
  for (const m of pageOf('msgs', [...msgs].reverse())) { // newest first
    const li = el('li', 'item');
    const head = el('div', 'msg-head');
    head.append(el('span', 'who', m.from === 'pc' ? t('fromPc') : t('fromPhone')));
    head.append(el('span', 'tnum', new Date(m.t).toLocaleTimeString(ui.lang === 'zh' ? 'zh-CN' : 'en', { hour: '2-digit', minute: '2-digit' })));
    const acts = el('span', 'acts');
    acts.append(button(t('copy'), 'btn small', async () => flash((await copyText(m.text)) ? t('copied') : t('copyFail'))));
    if (isHost) {
      acts.append(button(t('toClip'), 'btn small', async () => {
        const r = await api('POST', `/api/host/clip/set/${m.id}`).catch(() => null);
        flash(r && r.ok ? t('clipDone') : t('noClip'));
      }));
    }
    acts.append(button(t('del'), 'btn small', () => delMsg(m.id)));
    head.append(acts);
    li.append(head, el('div', 'msg-text', m.text));
    ul.append(li);
  }
}

async function sendText() {
  const ta = $('text');
  const v = ta.value;
  if (!v.trim() || !w || stopped) return;
  const b = enc.encode(v);
  if (b.length > TEXT_MAX) {
    flash(t('tooLarge'));
    return;
  }
  $('send-text').disabled = true;
  try {
    const r = await api('POST', '/api/msg', sealMsg(KIND.TEXT, b));
    if (!r.ok) throw new Error(await errOf(r));
    ta.value = '';
  } catch (e) {
    flash(t('sendFail', { e: e.message }));
  }
  $('send-text').disabled = false;
}

// ---- state: long polling ----
let ver = 0, lastMsg = 0;

function apply(s) {
  ver = s.ver;
  const m = s.mode === 'plain' ? 'plain' : 'aead';
  if (m !== mode) {
    mode = m;
    renderBadge();
  }
  let changed = false;
  // msg_ids lists every message the hub still keeps: the others were deleted (here, on the
  // other side, or by another tab). Ids only grow, so lastMsg stays right after a deletion.
  if (Array.isArray(s.msg_ids)) {
    const live = new Set(s.msg_ids);
    const kept = msgs.filter(x => live.has(x.id));
    if (kept.length !== msgs.length) {
      msgs = kept;
      changed = true;
    }
  }
  for (const x of s.msgs) {
    if (x.id > lastMsg) {
      msgs.push(x);
      lastMsg = x.id;
      changed = true;
    }
  }
  if (msgs.length > 50) msgs = msgs.slice(-50);
  if (changed) renderMsgs();
  outFiles = s.out;
  renderOut(false);
  if (isHost) {
    inFiles = s.in || [];
    renderIn(false);
  }
}

// Each long poll has its own 32 s deadline (the server answers within 25 s): a phone that
// slept or lost Wi-Fi does not stay on a half-open connection with a stale list.
const POLL_DEADLINE = 32000;
let pollCtl = null, pollStarted = 0, forceSync = false;

// Ask for a fresh snapshot now (v=0 makes the server answer at once), dropping the poll in
// flight unless it began a moment ago. Called when the page becomes visible, regains focus
// or the network comes back, and after a download of a file that no longer exists.
function kickPoll() {
  if (stopped || !w) return;
  forceSync = true;
  if (pollCtl && Date.now() - pollStarted > 1500) {
    pollCtl.kicked = true;
    pollCtl.abort();
  }
}

async function poll() {
  let fails = 0;
  while (!stopped) {
    const ctl = new AbortController();
    const timer = setTimeout(() => { ctl.timedOut = true; ctl.abort(); }, POLL_DEADLINE);
    pollCtl = ctl;
    pollStarted = Date.now();
    const v = forceSync ? 0 : ver;
    forceSync = false;
    try {
      const r = await api('GET', `/api/state?v=${v}&m=${lastMsg}`, undefined, undefined, ctl.signal);
      if (r.status === 401 || r.status === 403) {
        banner(t('authFail'), 'auth');
        return;
      }
      if (!r.ok) throw new Error(String(r.status));
      apply(JSON.parse(dec.decode(openMsg(KIND.STATE, new Uint8Array(await r.arrayBuffer())))));
      if (fails && bannerKind === 'offline') banner(null);
      if (mode === 'plain') renderBadge();
      fails = 0;
    } catch (e) {
      if (stopped) return;
      if (ctl.kicked) continue; // back in view: ask again at once
      fails++;
      if (fails >= 2) banner(t('offline'), 'offline');
      if (!ctl.timedOut) await sleep(Math.min(5000, 400 * fails));
      if (fails % 3 === 0) await syncClock().catch(() => {});
    } finally {
      clearTimeout(timer);
      if (pollCtl === ctl) pollCtl = null;
    }
  }
}

// ---- console: addresses, QR code, clipboard, stop ----
let info = null, currentIp = '', qrUrl = '';

function renderIps() {
  if (!info) return;
  const box = $('ips');
  box.textContent = '';
  const ips = info.ips.length ? info.ips : [{ ip: info.ip, name: 'localhost', virt: 0 }];
  for (const x of ips) {
    const b = el('button', 'pill' + (x.ip === currentIp ? ' active' : ''));
    b.type = 'button';
    b.append(el('span', 'mono', x.ip), el('span', 'pill-name', x.name));
    b.addEventListener('click', () => showQr(x.ip));
    box.append(b);
  }
}

async function showQr(ip) {
  const r = await api('GET', '/api/host/qr.svg?ip=' + ip);
  if (!r.ok) return;
  const blob = await r.blob();
  if (qrUrl) URL.revokeObjectURL(qrUrl);
  qrUrl = URL.createObjectURL(blob);
  $('qr').src = qrUrl;
  $('qr').alt = 'QR: http://' + ip + ':' + info.port + '/';
  currentIp = ip;
  $('phone-url').textContent = `http://${ip}:${info.port}/#k=${K64}`;
  renderIps();
}

async function initHost() {
  $('host').hidden = false;
  $('in-sec').hidden = false;
  $('stop').hidden = false;
  $('clip-send').hidden = false;
  $('direct-wrap').hidden = true;
  const r = await api('GET', '/api/host/info');
  if (!r.ok) throw new Error(r.status === 403 ? 'host' : String(r.status));
  info = await r.json();
  $('inbox').textContent = info.inbox;
  await showQr(info.ip);
  $('open-inbox').addEventListener('click', async () => {
    const res = await api('POST', '/api/host/inbox/open').catch(() => null);
    if (!res || !res.ok) flash(t('folderFail'));
  });
  $('clip-send').addEventListener('click', async () => {
    const res = await api('POST', '/api/host/clip/send').catch(() => null);
    if (!res || !res.ok) flash(res && res.status === 404 ? t('clipEmpty') : t('noClip'));
  });
  $('stop').addEventListener('click', async () => {
    if (!window.confirm(t('stopConfirm'))) return;
    await api('POST', '/api/host/stop').catch(() => {});
    shutdown();
  });
}

function shutdown() {
  stopped = true;
  if (pollCtl) pollCtl.abort();
  if (w) w.beam_wasm_wipe();
  if (qrUrl) URL.revokeObjectURL(qrUrl);
  $('qr').removeAttribute('src');
  closeLightbox();
  dropPreviews();
  for (const id of ['file', 'file-media', 'file-any', 'file-cam', 'text', 'send-text', 'clip-send', 'stop', 'open-inbox'])
    $(id).disabled = true;
  banner(t('stopped'), 'stopped', 'info');
}

// ---- start ----
function bindUi() {
  $('btn-zh').addEventListener('click', () => { ui.lang = 'zh'; renderChrome(); });
  $('btn-en').addEventListener('click', () => { ui.lang = 'en'; renderChrome(); });
  $('btn-theme').addEventListener('click', () => { ui.theme = ui.theme === 'light' ? 'dark' : 'light'; renderChrome(); });
  // the console's drop zone, and the phone's photo picker, any file and camera: one upload queue
  for (const id of ['file', 'file-media', 'file-any', 'file-cam']) {
    $(id).addEventListener('change', e => {
      enqueue(Array.from(e.target.files || []));
      e.target.value = '';
    });
  }
  $('send-text').addEventListener('click', sendText);
  $('clear-done').addEventListener('click', clearDone);
  $('text').addEventListener('keydown', e => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      sendText();
    }
  });
  $('lb-close').addEventListener('click', closeLightbox);
  $('lb-open').addEventListener('click', () => {
    if (!lb) return;
    lb.shared = true;
    window.open(lb.url, '_blank', 'noopener');
  });
  $('lightbox').addEventListener('click', e => { if (e.target === $('lightbox')) closeLightbox(); });
  $('lb-img').addEventListener('error', () => {
    if (lb && lb.kind === 'image') {
      closeLightbox();
      flash(t('previewFail'));
    }
  });
  for (const id of ['lb-video', 'lb-audio']) { // a codec this browser lacks (HEVC .mov, ...)
    $(id).addEventListener('error', () => {
      if (lb && $(id).getAttribute('src')) {
        closeLightbox();
        flash(t('playFail'));
      }
    });
  }
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeLightbox(); });
  // a phone back from sleep, another app or a dropped Wi-Fi resyncs at once
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') kickPoll(); });
  window.addEventListener('pageshow', kickPoll);
  window.addEventListener('focus', kickPoll);
  window.addEventListener('online', kickPoll);
  const hasFiles = e => e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files');
  document.addEventListener('dragover', e => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    document.body.classList.add('dragging');
  });
  document.addEventListener('dragleave', e => {
    if (!e.relatedTarget) document.body.classList.remove('dragging');
  });
  document.addEventListener('drop', e => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    document.body.classList.remove('dragging');
    enqueue(Array.from(e.dataTransfer.files || []));
  });
}

async function main() {
  bindUi();
  $('phone-hero').hidden = isHost;
  $('drop').hidden = !isHost; // phones get the photo picker, any file and the camera instead
  $('pick').hidden = isHost;
  renderChrome();
  // theme.js froze transitions before the first paint; the page is drawn in its theme now,
  // so let them run again from the frame after next (as on acuens.dev)
  requestAnimationFrame(() => requestAnimationFrame(() => document.documentElement.classList.remove('no-anim')));
  if (!K64) {
    banner(t('noKey'), 'fatal');
    return;
  }
  const key = b64urlDecode(K64);
  if (!key || key.length !== 32 || (isHost && (b64urlDecode(H64) || []).length !== 16)) {
    banner(t('badKey'), 'fatal');
    return;
  }
  if (typeof WebAssembly !== 'object') {
    banner(t('noWasm'), 'fatal');
    return;
  }
  try {
    const bytes = await (await fetch('beam_crypto.wasm', { cache: 'no-store' })).arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    w = instance.exports;
  } catch (e) {
    banner(t('noWasm') + ' (' + e.message + ')', 'fatal');
    return;
  }
  if (w.beam_wasm_selftest() !== 0) {
    banner(t('selftestFail'), 'fatal');
    return;
  }
  mem().set(key, w.beam_wasm_key());
  w.beam_wasm_init();
  key.fill(0);
  try {
    await syncClock();
  } catch (_) {
    banner(t('offline'), 'offline');
  }
  renderBadge();
  if (isHost) {
    try {
      await initHost();
    } catch (e) {
      banner(t('authFail'), 'auth');
      return;
    }
  }
  poll();
}

main();
