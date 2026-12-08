'use strict';
/* Şifre Kasası v2 — tek sayfa uygulama.
   Veri: Google Drive'da tek dosya (molwex-sifre-kasasi.json), içeriği ana şifreyle AES-GCM şifreli.
   Anahtar: PBKDF2-SHA256 (600.000 tur). Sunucu yok; şifre çözme yalnızca cihazda. */

const CFG = {
  clientId: '617460639717-7g8tp049kcqe2m3f8kmtbapq3dqphvnb.apps.googleusercontent.com',
  scope: 'https://www.googleapis.com/auth/drive.file',
  fileName: 'molwex-sifre-kasasi.json',
  iter: 600000,
  trashDays: 30,
};
const CACHE_KEY = 'kasa.cache.v1', FILEID_KEY = 'kasa.fileId.v1', PREFS_KEY = 'kasa.prefs.v1', RECENT_KEY = 'kasa.recent.v1';

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (buf) => { const u = new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const norm = (s) => String(s || '').toLocaleLowerCase('tr-TR');
const cmp = (a, b) => String(a || '').localeCompare(String(b || ''), 'tr', { sensitivity: 'base' });
const fmtDate = (t) => (t ? new Date(t).toLocaleDateString('tr-TR', { day: '2-digit', month: 'short', year: 'numeric' }) : '—');
const fmtDT = (t) => (t ? new Date(t).toLocaleString('tr-TR', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—');
const DAY = 86400000;

const prefs = Object.assign({ theme: 'system', lockMin: 5, clipSec: 30, sort: 'group', gen: { len: 20, upper: true, lower: true, digit: true, sym: true, noAmb: true, mode: 'random', words: 4 } }, JSON.parse(localStorage.getItem(PREFS_KEY) || '{}'));
const savePrefs = () => localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
const recent = JSON.parse(localStorage.getItem(RECENT_KEY) || '{}');
const touchRecent = (id) => { recent[id] = Date.now(); localStorage.setItem(RECENT_KEY, JSON.stringify(recent)); };

const S = {
  token: null, tokenExp: 0, tokenClient: null,
  fileId: localStorage.getItem(FILEID_KEY) || null, remoteVersion: null,
  key: null, salt: null, data: null,
  view: 'all', sel: null, mode: 'view', query: '', selMode: false, checked: new Set(),
  reveal: new Set(), showHist: false, mDetail: false, drawer: false,
  dirty: false, syncing: false, again: false, lastAct: Date.now(), sync: { state: 'busy', title: 'Bağlanıyor…' },
  an: null, listIds: [], genOut: '', genHist: [],
};

/* ================= ikonlar ================= */
const ICONS = {
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  star: '<path d="m12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1L3.2 9.5l6.1-.9z"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  alert: '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
  shield: '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M16 7l3 3M14 9l2 2"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  tag: '<path d="M20.6 13.4 13.4 20.6a2 2 0 0 1-2.8 0L3 13V3h10l7.6 7.6a2 2 0 0 1 0 2.8z"/><circle cx="7.5" cy="7.5" r="1.5"/>',
  trash: '<path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14M10 11v5M14 11v5"/>',
  copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="m3 3 18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3 3.9M6.6 6.6A17 17 0 0 0 2 12s3.5 7 10 7a9.7 9.7 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
  ext: '<path d="M14 4h6v6M20 4l-9 9M19 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h5"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="m13.5 6.5 4 4"/>',
  back: '<path d="m15 18-6-6 6-6"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>',
  dice: '<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M8 8h.01M16 16h.01M12 12h.01M16 8h.01M8 16h.01"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  check: '<path d="m5 12 5 5L20 7"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  bank: '<path d="M3 10h18L12 4zM5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
  building: '<path d="M4 21V5l8-3 8 3v16M2 21h20M9 21v-4h6v4M8 9h.01M12 9h.01M16 9h.01M8 13h.01M12 13h.01M16 13h.01"/>',
  device: '<rect x="6" y="2" width="12" height="20" rx="2"/><path d="M11 18h2"/>',
  file: '<path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8z"/><path d="M14 3v5h5"/>',
  upload: '<path d="M12 16V4M6 10l6-6 6 6M4 20h16"/>',
  download: '<path d="M12 4v12M6 10l6 6 6-6M4 20h16"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
  checkSq: '<rect x="3" y="3" width="18" height="18" rx="3"/><path d="m8 12 3 3 5-6"/>',
  dup: '<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3M14.5 11.5v6M11.5 14.5h6"/>',
  restore: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
  sliders: '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>',
};
const ic = (n, c = '') => `<svg class="i ${c}" viewBox="0 0 24 24" aria-hidden="true">${ICONS[n] || ''}</svg>`;

const TYPES = {
  web: { label: 'Web sitesi', icon: 'globe' }, bank: { label: 'Banka / finans', icon: 'bank' },
  server: { label: 'Sunucu / ağ', icon: 'server' }, email: { label: 'E-posta', icon: 'mail' },
  official: { label: 'Resmi kurum', icon: 'building' }, device: { label: 'Cihaz / donanım', icon: 'device' },
  other: { label: 'Diğer', icon: 'file' },
};
function typeOf(e) {
  if (e.type && TYPES[e.type]) return e.type;
  const s = norm(`${e.group} ${e.title} ${e.url}`);
  if (/banka|bank|iban|kart|kredi|akbank|garanti|ziraat|yapı ?kredi|halk|vakıf|iş bank|finans|pos\b|fon/.test(s)) return 'bank';
  if (/e-?devlet|sgk|gib|vergi|resm|belediye|noter|ticaret sicil|mersis|kep\b|e-?fatura|e-?imza|uyap|tse/.test(s)) return 'official';
  if (/mail|e-posta|outlook|gmail|smtp|imap|exchange/.test(s)) return 'email';
  if (/server|sunucu|sql|ssh|vpn|rdp|uzak|firewall|modem|router|switch|wifi|wi-fi|ağ\b|nas\b|tailscale|hosting|domain|dns|natro|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(s)) return 'server';
  if (/kamera|dvr|nvr|yazıcı|printer|telefon|sim\b|puk|cihaz|alarm|santral/.test(s)) return 'device';
  if (/https?:|www\.|\.com|\.net|\.org|\.tr\b|panel|portal|site/.test(s)) return 'web';
  return 'other';
}

/* ================= kripto ================= */
async function deriveKey(pw, salt, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function sealObj(obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, S.key, enc.encode(JSON.stringify(obj)));
  return JSON.stringify({ app: 'sifre-kasasi', v: 1, kdf: 'PBKDF2-SHA256', iter: CFG.iter, salt: b64(S.salt), iv: b64(iv), ct: b64(ct) });
}
async function openBlob(text, pw) {
  const f = JSON.parse(text);
  if (f.app !== 'sifre-kasasi') throw new Error('Tanınmayan dosya');
  const salt = unb64(f.salt);
  const key = await deriveKey(pw, salt, f.iter || CFG.iter);
  let pt;
  try { pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, key, unb64(f.ct)); } catch { throw new Error('Ana şifre yanlış'); }
  return { key, salt, data: JSON.parse(dec.decode(pt)) };
}
async function openWithKey(text) {
  const f = JSON.parse(text);
  if (b64(S.salt) !== f.salt) throw new Error('Kasa başka bir ana şifreyle değiştirilmiş, yeniden giriş yap');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, S.key, unb64(f.ct));
  return JSON.parse(dec.decode(pt));
}

/* ================= Google oturum ================= */
const gisLoaded = () => !!(window.google && google.accounts && google.accounts.oauth2);
const tokenValid = () => S.token && Date.now() < S.tokenExp - 60000;
/* fromUser=true yalnızca bir dokunuş/tıklama içinden (iPhone açılır pencereyi başka türlü engeller) */
function getToken(fromUser = false) {
  return new Promise((resolve, reject) => {
    if (tokenValid()) return resolve(S.token);
    if (!fromUser) return reject(new Error('Google oturumu yenilenmeli — eşitleme düğmesine dokun'));
    if (!gisLoaded()) return reject(new Error('Google bağlantısı henüz yüklenmedi, tekrar dene'));
    if (!S.tokenClient) S.tokenClient = google.accounts.oauth2.initTokenClient({ client_id: CFG.clientId, scope: CFG.scope, callback: () => {} });
    S.tokenClient.callback = (r) => {
      if (r.error) return reject(new Error(r.error_description || r.error));
      S.token = r.access_token; S.tokenExp = Date.now() + (r.expires_in || 3600) * 1000; resolve(S.token);
    };
    S.tokenClient.error_callback = (e) => reject(new Error(e && e.type === 'popup_closed' ? 'Google penceresi kapatıldı' : 'Google girişi açılamadı'));
    S.tokenClient.requestAccessToken({ prompt: '' });
  });
}
async function api(url, opt = {}, retry = true) {
  const tok = await getToken(false);
  const r = await fetch(url, { ...opt, headers: { ...(opt.headers || {}), Authorization: 'Bearer ' + tok } });
  if (r.status === 401 && retry) { S.token = null; return api(url, opt, false); }
  if (!r.ok) throw new Error('Drive hatası ' + r.status);
  return r;
}

/* ================= Drive dosyası ================= */
const DRV = 'https://www.googleapis.com/drive/v3/files';
const UPL = 'https://www.googleapis.com/upload/drive/v3/files';
async function findFile() {
  const q = encodeURIComponent(`name='${CFG.fileName}' and trashed=false`);
  const j = await (await api(`${DRV}?q=${q}&spaces=drive&fields=files(id,version,modifiedTime)&orderBy=modifiedTime desc`)).json();
  return j.files && j.files[0] ? j.files[0] : null;
}
async function downloadFile(id) {
  const text = await (await api(`${DRV}/${id}?alt=media`)).text();
  const m = await (await api(`${DRV}/${id}?fields=version`)).json();
  return { text, version: m.version };
}
const remoteVersion = async (id) => (await (await api(`${DRV}/${id}?fields=version`)).json()).version;
async function createFile(text) {
  const b = 'kasa' + Math.random().toString(36).slice(2);
  const body = `--${b}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n` +
    JSON.stringify({ name: CFG.fileName, mimeType: 'application/json', description: 'Şifre Kasası (şifreli)' }) +
    `\r\n--${b}\r\nContent-Type: application/json\r\n\r\n${text}\r\n--${b}--`;
  return (await api(`${UPL}?uploadType=multipart&fields=id,version`, { method: 'POST', headers: { 'Content-Type': 'multipart/related; boundary=' + b }, body })).json();
}
const updateFile = async (id, text) => (await api(`${UPL}/${id}?uploadType=media&fields=id,version`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: text })).json();

/* ================= birleştirme ================= */
function merge(local, remote) {
  const map = new Map();
  for (const e of remote.entries || []) map.set(e.id, e);
  for (const e of local.entries || []) { const o = map.get(e.id); if (!o || (e.updated || 0) >= (o.updated || 0)) map.set(e.id, e); }
  return { ...remote, ...local, entries: [...map.values()], updated: Date.now() };
}

/* ================= eşitleme ================= */
function setSync(state, title) {
  S.sync = { state: state || '', title: title || '' };
  const short = state === 'busy' ? 'Eşitleniyor…' : state === 'bad' ? 'Eşitlenemedi — dokun' : title.replace('Eşitlendi ', 'Eşitlendi · ');
  document.querySelectorAll('.js-sync').forEach((el) => {
    el.title = title || ''; const d = el.querySelector('.dot'); if (d) d.className = 'dot ' + (state || '');
    const t = el.querySelector('.st'); if (t) t.textContent = short;
  });
}
async function save(opts = {}) {
  S.dirty = true; S.data.updated = Date.now();
  const text = await sealObj(S.data);
  localStorage.setItem(CACHE_KEY, text);
  if (!opts.noRender) renderAll();
  syncNow();
}
async function syncNow() {
  if (S.syncing) { S.again = true; return; }
  S.syncing = true; setSync('busy', 'Eşitleniyor…');
  try {
    if (!S.fileId) {
      const f = await createFile(await sealObj(S.data));
      S.fileId = f.id; S.remoteVersion = f.version; localStorage.setItem(FILEID_KEY, f.id);
    } else {
      const rv = await remoteVersion(S.fileId);
      if (S.remoteVersion && rv !== S.remoteVersion) {
        const { text, version } = await downloadFile(S.fileId);
        const remote = await openWithKey(text);
        S.data = S.dirty ? merge(S.data, remote) : remote; S.remoteVersion = version; renderAll();
      }
      if (S.dirty) {
        const text = await sealObj(S.data);
        const r = await updateFile(S.fileId, text);
        S.remoteVersion = r.version; localStorage.setItem(CACHE_KEY, text);
      }
    }
    S.dirty = false; setSync('', 'Eşitlendi ' + new Date().toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }));
  } catch (e) {
    setSync('bad', 'Eşitlenemedi: ' + e.message);
    if (S.dirty) toast('Cihaza kaydedildi; Drive ile eşitlenemedi. Eşitleme düğmesine dokun.');
  } finally {
    S.syncing = false; if (S.again) { S.again = false; syncNow(); }
  }
}
async function refreshFromDrive() {
  try {
    if (!S.key) return;
    if (!S.fileId) { const f = await findFile(); if (!f) return; S.fileId = f.id; localStorage.setItem(FILEID_KEY, f.id); }
    const { text, version } = await downloadFile(S.fileId);
    const remote = await openWithKey(text);
    S.data = S.dirty ? merge(S.data, remote) : remote;
    S.remoteVersion = version; localStorage.setItem(CACHE_KEY, text);
    renderAll(); setSync('', 'Eşitlendi ' + new Date().toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }));
    if (purgeOld() || S.dirty) save();
  } catch (e) { setSync('bad', 'Çevrimdışı / eşitlenemedi: ' + e.message); }
}
async function userSync() {
  try { await getToken(true); } catch (e) { return toast(e.message); }
  await refreshFromDrive(); if (S.dirty) await syncNow();
  toast(S.sync.state === 'bad' ? 'Eşitlenemedi' : 'Eşitlendi');
}
function purgeOld() {
  let ch = false; const lim = Date.now() - CFG.trashDays * DAY;
  for (const e of S.data.entries) if (e.deleted && !e.purged && e.deletedAt && e.deletedAt < lim) { wipe(e); ch = true; }
  return ch;
}
function wipe(e) {
  for (const k of ['pass', 'pin', 'secret', 'notes', 'user', 'account', 'url']) e[k] = '';
  e.history = []; e.fields = []; e.purged = true; e.updated = Date.now();
}

/* ================= kilit akışı ================= */
let pendingText = null;
function showLock(msg) {
  S.key = null; S.data = null; S.salt = null; pendingText = null; S.sel = null; S.mode = 'view'; S.reveal.clear(); closeModal();
  $('shell').classList.add('hidden'); $('lock').classList.remove('hidden');
  ['side', 'listPane', 'detailPane', 'tabbar'].forEach((id) => ($(id).innerHTML = ''));
  $('masterPw').value = ''; $('lockErr').textContent = msg || '';
  const cached = localStorage.getItem(CACHE_KEY);
  if (cached) { pendingText = cached; showUnlock('Ana şifreni gir.'); }
  else { $('btnConnect').classList.remove('hidden'); $('unlockForm').classList.add('hidden'); $('createForm').classList.add('hidden'); $('lockMsg').textContent = 'Google hesabınla bağlan.'; }
}
function showUnlock(msg) {
  $('btnConnect').classList.add('hidden'); $('createForm').classList.add('hidden');
  $('unlockForm').classList.remove('hidden'); $('lockMsg').textContent = msg;
  setTimeout(() => $('masterPw').focus(), 50);
}
$('btnConnect').onclick = async () => {
  $('lockErr').textContent = '';
  try {
    $('lockMsg').textContent = 'Bağlanılıyor…';
    await getToken(true);
    const f = await findFile();
    if (f) {
      const { text, version } = await downloadFile(f.id);
      S.fileId = f.id; S.remoteVersion = version; localStorage.setItem(FILEID_KEY, f.id);
      pendingText = text; localStorage.setItem(CACHE_KEY, text);
      showUnlock('Kasa bulundu. Ana şifreni gir.');
    } else { $('btnConnect').classList.add('hidden'); $('createForm').classList.remove('hidden'); $('lockMsg').textContent = 'Bağlandı.'; }
  } catch (e) { $('lockErr').textContent = e.message; $('lockMsg').textContent = 'Google hesabınla bağlan.'; }
};
$('unlockForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const pw = $('masterPw').value; $('lockErr').textContent = ''; $('lockMsg').textContent = 'Açılıyor…';
  const tokP = tokenValid() ? Promise.resolve() : getToken(true).catch(() => {});
  try {
    const r = await openBlob(pendingText, pw);
    S.key = r.key; S.salt = r.salt; S.data = r.data; $('masterPw').value = '';
    enterMain();
    tokP.then(() => refreshFromDrive());
  } catch (e) { $('lockErr').textContent = e.message; $('lockMsg').textContent = 'Ana şifreni gir.'; }
};
$('createForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const a = $('newPw1').value, b = $('newPw2').value;
  if (a.length < 12) return ($('lockErr').textContent = 'Ana şifre en az 12 karakter olmalı.');
  if (a !== b) return ($('lockErr').textContent = 'Şifreler aynı değil.');
  S.salt = crypto.getRandomValues(new Uint8Array(16)); S.key = await deriveKey(a, S.salt, CFG.iter);
  $('newPw1').value = $('newPw2').value = '';
  S.data = { entries: [], updated: Date.now() };
  S.dirty = true; enterMain(); await syncNow();
  toast('Kasa oluşturuldu.');
};
document.addEventListener('click', (ev) => {
  const b = ev.target.closest('[data-eye]'); if (!b) return;
  const i = $(b.dataset.eye); i.type = i.type === 'password' ? 'text' : 'password'; b.innerHTML = ic(i.type === 'password' ? 'eye' : 'eyeOff');
});
document.querySelectorAll('[data-eye]').forEach((b) => (b.innerHTML = ic('eye')));
function enterMain() {
  $('lock').classList.add('hidden'); $('shell').classList.remove('hidden');
  S.lastAct = Date.now(); S.view = 'all'; S.sel = null; S.mode = 'view'; renderAll();
}

/* otomatik kilit */
['click', 'keydown', 'touchstart', 'scroll', 'mousemove'].forEach((ev) => document.addEventListener(ev, () => (S.lastAct = Date.now()), { passive: true, capture: true }));
setInterval(() => { if (S.key && prefs.lockMin > 0 && Date.now() - S.lastAct > prefs.lockMin * 60000) showLock('Hareketsizlik nedeniyle kilitlendi.'); }, 5000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) S.hiddenAt = Date.now();
  else if (S.key && prefs.lockMin > 0 && S.hiddenAt && Date.now() - S.hiddenAt > prefs.lockMin * 60000) showLock('Kilitlendi.');
  else if (S.key && S.mode === 'view') refreshFromDrive();
});

/* ================= analiz ================= */
const live = () => (S.data ? S.data.entries.filter((e) => !e.deleted) : []);
const trash = () => (S.data ? S.data.entries.filter((e) => e.deleted && !e.purged && e.deletedAt) : []);
const byId = (id) => S.data && S.data.entries.find((e) => e.id === id);
const COMMON = /^(123|1234|12345|123456|1234567|12345678|123456789|password|şifre|sifre|qwerty|asdf|admin|abc|111|000|654321|molwex)/i;
function strength(p) {
  if (!p) return -1;
  let pool = 0;
  if (/[a-zçğıöşü]/.test(p)) pool += 26; if (/[A-ZÇĞİÖŞÜ]/.test(p)) pool += 26; if (/\d/.test(p)) pool += 10; if (/[^\wçğıöşüÇĞİÖŞÜ]/.test(p)) pool += 32;
  let bits = p.length * Math.log2(pool || 1);
  const uniq = new Set(p).size; if (uniq <= 2) bits = Math.min(bits, 10); else if (uniq < p.length / 2) bits *= 0.75;
  if (COMMON.test(p) || /^\d+$/.test(p)) bits *= 0.5;
  return bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
}
const STR_LABEL = ['Çok zayıf', 'Zayıf', 'Orta', 'Güçlü', 'Çok güçlü'];
const passAge = (e) => e.passChanged || e.created || e.updated || 0;
function analyze() {
  const L = live(), cnt = new Map();
  for (const e of L) if (e.pass) cnt.set(e.pass, (cnt.get(e.pass) || 0) + 1);
  const weak = new Set(), reused = new Set(), old = new Set(), noPw = new Set(), crit = new Set();
  for (const e of L) {
    if (e.pass) { if (strength(e.pass) <= 1) weak.add(e.id); if (cnt.get(e.pass) > 1) reused.add(e.id); if (Date.now() - passAge(e) > 365 * DAY) old.add(e.id); }
    else if (e.user) noPw.add(e.id);
    if (e.importance === 'KRİTİK') crit.add(e.id);
  }
  const withPw = L.filter((e) => e.pass).length || 1;
  const bad = new Set([...weak, ...reused, ...old]).size;
  const score = Math.max(0, Math.round(100 - (weak.size * 1.0 + reused.size * 0.8 + old.size * 0.4) / withPw * 100));
  const groups = {}, tags = {}, types = {};
  for (const e of L) {
    const g = e.group || 'Genel'; groups[g] = (groups[g] || 0) + 1;
    for (const t of e.tags || []) tags[t] = (tags[t] || 0) + 1;
    const ty = typeOf(e); types[ty] = (types[ty] || 0) + 1;
  }
  return { L, cnt, weak, reused, old, noPw, crit, bad, score, groups, tags, types, fav: L.filter((e) => e.fav).length };
}

/* ================= görünüm seçimi ================= */
const isPage = () => S.view.startsWith('p:');
function viewTitle(v = S.view) {
  if (v === 'all') return 'Tüm kayıtlar'; if (v === 'fav') return 'Favoriler'; if (v === 'recent') return 'Son kullanılanlar';
  if (v === 'critical') return 'Kritik kayıtlar'; if (v === 'weak') return 'Zayıf şifreler'; if (v === 'reused') return 'Tekrar kullanılan şifreler';
  if (v === 'old') return '1 yıldan eski şifreler'; if (v === 'trash') return 'Çöp kutusu';
  if (v.startsWith('g:')) return v.slice(2); if (v.startsWith('t:')) return '#' + v.slice(2); if (v.startsWith('ty:')) return TYPES[v.slice(3)].label;
  return '';
}
function searchHit(e, q) {
  if (!q) return true;
  const hay = [e.title, e.user, e.notes, e.url, e.group, e.account, ...(e.tags || []), ...(e.fields || []).flatMap((f) => (f.s ? [f.k] : [f.k, f.v]))];
  return q.split(/\s+/).every((w) => hay.some((v) => norm(v).includes(w)));
}
function currentList() {
  const A = S.an, v = S.view;
  let list;
  if (v === 'trash') list = trash();
  else {
    list = A.L;
    if (v === 'fav') list = list.filter((e) => e.fav);
    else if (v === 'recent') list = list.filter((e) => recent[e.id]).sort((a, b) => recent[b.id] - recent[a.id]).slice(0, 40);
    else if (v === 'critical') list = list.filter((e) => A.crit.has(e.id));
    else if (v === 'weak') list = list.filter((e) => A.weak.has(e.id));
    else if (v === 'reused') list = list.filter((e) => A.reused.has(e.id));
    else if (v === 'old') list = list.filter((e) => A.old.has(e.id));
    else if (v.startsWith('g:')) list = list.filter((e) => (e.group || 'Genel') === v.slice(2));
    else if (v.startsWith('t:')) list = list.filter((e) => (e.tags || []).includes(v.slice(2)));
    else if (v.startsWith('ty:')) list = list.filter((e) => typeOf(e) === v.slice(3));
  }
  const q = norm(S.query).trim();
  if (q) list = list.filter((e) => searchHit(e, q));
  if (v === 'recent' && !q) return list;
  const s = prefs.sort;
  list = [...list];
  if (v === 'reused') list.sort((a, b) => cmp(a.pass, b.pass) || cmp(a.title, b.title));
  else if (s === 'name') list.sort((a, b) => cmp(a.title, b.title));
  else if (s === 'updated') list.sort((a, b) => (b.updated || 0) - (a.updated || 0));
  else if (s === 'strength') list.sort((a, b) => strength(a.pass) - strength(b.pass) || cmp(a.title, b.title));
  else if (s === 'importance') { const r = { 'KRİTİK': 0, 'YÜKSEK': 1 }; list.sort((a, b) => (r[a.importance] ?? 2) - (r[b.importance] ?? 2) || cmp(a.title, b.title)); }
  else list.sort((a, b) => cmp(a.group || 'Genel', b.group || 'Genel') || cmp(a.title, b.title));
  return list;
}
function go(v) {
  S.view = v; S.drawer = false; S.checked.clear(); S.selMode = false;
  if (isPage()) { S.mode = 'view'; S.mDetail = false; }
  else { S.mDetail = false; if (S.sel && !currentListIds().includes(S.sel)) { S.sel = null; S.mode = 'view'; } }
  renderAll();
  if (!isPage()) $('listBody') && ($('listBody').scrollTop = 0);
}
function currentListIds() { S.an = analyze(); return currentList().map((e) => e.id); }

/* ================= çizim ================= */
function renderAll() {
  if (!S.data) return;
  S.an = analyze();
  const sh = $('shell');
  sh.classList.toggle('page', isPage());
  sh.classList.toggle('detail', !isPage() && S.mDetail);
  sh.classList.toggle('drawer', S.drawer);
  renderSide(); renderTabbar();
  if (!isPage()) { renderListHead(); renderListBody(); }
  renderDetail();
  setSync(S.sync.state, S.sync.title);
}
function sItem(v, icon, label, n, cls = '') {
  return `<button class="s-item ${S.view === v ? 'on' : ''}" data-go="${esc(v)}">${ic(icon)}<span>${esc(label)}</span>${n !== undefined && n !== '' ? `<span class="n ${cls}">${n}</span>` : ''}</button>`;
}
function renderSide() {
  const A = S.an;
  const groups = Object.keys(A.groups).sort(cmp), tags = Object.keys(A.tags).sort(cmp), types = Object.keys(TYPES).filter((t) => A.types[t]);
  $('side').innerHTML = `
    <div class="s-brand"><img src="icon-192.png" alt="">Şifre Kasası</div>
    <button class="btn accent block s-new" data-act="new">${ic('plus')}Yeni kayıt</button>
    ${sItem('all', 'grid', 'Tüm kayıtlar', A.L.length)}
    ${sItem('fav', 'star', 'Favoriler', A.fav || '')}
    ${sItem('recent', 'clock', 'Son kullanılanlar')}
    ${sItem('critical', 'alert', 'Kritik', A.crit.size || '')}
    <div class="s-sec">Araçlar</div>
    ${sItem('p:security', 'shield', 'Güvenlik raporu', A.bad || '', A.bad ? 'bad' : '')}
    ${sItem('p:generator', 'dice', 'Şifre üretici')}
    ${sItem('p:settings', 'gear', 'Ayarlar')}
    <div class="s-sec">Klasörler</div>
    ${groups.map((g) => sItem('g:' + g, 'folder', g, A.groups[g])).join('')}
    <div class="s-sec">Türler</div>
    ${types.map((t) => sItem('ty:' + t, TYPES[t].icon, TYPES[t].label, A.types[t])).join('')}
    ${tags.length ? `<div class="s-sec">Etiketler</div>${tags.map((t) => sItem('t:' + t, 'tag', t, A.tags[t])).join('')}` : ''}
    <div class="s-sec"></div>
    ${sItem('trash', 'trash', 'Çöp kutusu', trash().length || '')}
    <div class="s-foot">
      <button class="s-sync js-sync" data-act="sync"><span class="dot"></span><span class="st"></span></button>
      <button class="ib" data-act="lock" title="Kilitle (Ctrl+L)">${ic('lock')}</button>
    </div>`;
}
function renderTabbar() {
  const t = (v, icon, label, on) => `<button class="${on ? 'on' : ''}" data-go="${v}">${ic(icon)}<span>${label}</span></button>`;
  const v = S.view;
  $('tabbar').innerHTML = t('all', 'grid', 'Kasa', !isPage() && v !== 'fav') + t('fav', 'star', 'Favoriler', v === 'fav') +
    t('p:security', 'shield', 'Güvenlik', v === 'p:security') + t('p:generator', 'dice', 'Üretici', v === 'p:generator') + t('p:settings', 'gear', 'Ayarlar', v === 'p:settings');
}
function renderListHead() {
  const sorts = [['group', 'Klasöre göre'], ['name', 'Ada göre (A-Z)'], ['updated', 'Son değişen'], ['importance', 'Öneme göre'], ['strength', 'En zayıf önce']];
  const n = S.checked.size;
  $('listPane').innerHTML = `
    <div class="l-head">
      <div class="l-top">
        <button class="ib m-only" data-act="drawer" title="Klasörler">${ic('menu')}</button>
        <div class="l-title">${esc(viewTitle())}<span class="l-count" id="lCount"></span></div>
        <button class="ib m-only js-sync" data-act="sync" title=""><span class="dot"></span></button>
        ${S.view === 'trash' ? `<button class="btn sm danger" data-act="emptyTrash">${ic('trash', 'sm')}Boşalt</button>` :
          `<button class="ib ${S.selMode ? 'on' : ''}" data-act="selMode" title="Çoklu seçim">${ic('checkSq')}</button>`}
      </div>
      <div class="search">${ic('search', 'sm')}<input id="q" type="search" placeholder="Ara…  ( / )" value="${esc(S.query)}" autocomplete="off" spellcheck="false"></div>
      <div class="l-tools">
        <select id="sortSel" title="Sıralama">${sorts.map(([k, l]) => `<option value="${k}" ${prefs.sort === k ? 'selected' : ''}>${l}</option>`).join('')}</select>
        ${S.selMode ? `<button class="btn sm ghost" data-act="checkAll">Tümünü seç</button>` : ''}
      </div>
    </div>
    ${S.selMode ? `<div class="bulk"><b>${n} seçili</b>
      <button class="btn sm" data-act="bulkMove" ${n ? '' : 'disabled'}>${ic('folder', 'sm')}Taşı</button>
      <button class="btn sm" data-act="bulkTag" ${n ? '' : 'disabled'}>${ic('tag', 'sm')}Etiket</button>
      <button class="btn sm" data-act="bulkImp" ${n ? '' : 'disabled'}>${ic('alert', 'sm')}Önem</button>
      <button class="btn sm" data-act="bulkFav" ${n ? '' : 'disabled'}>${ic('star', 'sm')}Favori</button>
      <button class="btn sm danger" data-act="bulkDel" ${n ? '' : 'disabled'}>${ic('trash', 'sm')}Sil</button></div>` : ''}
    <div class="l-body" id="listBody"></div>
    <button class="fab" data-act="new" aria-label="Yeni kayıt">${ic('plus')}</button>`;
}
function renderListBody() {
  const body = $('listBody'); if (!body) return;
  const A = S.an, list = currentList();
  S.listIds = list.map((e) => e.id);
  $('lCount').textContent = list.length;
  if (!list.length) {
    body.innerHTML = `<div class="empty">${ic(S.view === 'trash' ? 'trash' : S.query ? 'search' : 'key')}<div>${
      S.query ? 'Aramayla eşleşen kayıt yok.' : S.view === 'trash' ? 'Çöp kutusu boş.' : A.L.length ? 'Bu görünümde kayıt yok.' : 'Henüz kayıt yok. <b>Yeni kayıt</b> ile ekle ya da Ayarlar → CSV içe aktar.'}</div></div>`;
    return;
  }
  const grouped = prefs.sort === 'group' && !S.view.startsWith('g:') && !['recent', 'reused'].includes(S.view) && !S.query;
  let html = '', last = null;
  for (const e of list) {
    const g = e.group || 'Genel';
    if (grouped && g !== last) { html += `<div class="l-group">${esc(g)}</div>`; last = g; }
    if (S.view === 'reused' && e.pass !== last) { html += `<div class="l-group">Aynı şifre · ${A.cnt.get(e.pass)} kayıt</div>`; last = e.pass; }
    const ty = typeOf(e);
    const pills = [];
    if (e.importance === 'KRİTİK') pills.push('<span class="pill k">KRİTİK</span>'); else if (e.importance === 'YÜKSEK') pills.push('<span class="pill y">YÜKSEK</span>');
    if (A.reused.has(e.id) && S.view !== 'reused') pills.push('<span class="pill w" title="Bu şifre başka kayıtlarda da var">Tekrar</span>');
    else if (A.weak.has(e.id)) pills.push('<span class="pill w">Zayıf</span>');
    const sub = S.view === 'trash' ? 'Silinme: ' + fmtDate(e.deletedAt) : e.user || e.account || e.url || '';
    html += `<div class="row ${S.sel === e.id ? 'on' : ''}" data-id="${e.id}">
      ${S.selMode ? `<input type="checkbox" class="ck" data-ck="${e.id}" ${S.checked.has(e.id) ? 'checked' : ''}>` : ''}
      <div class="av t-${ty}">${esc((e.title || '?').trim().charAt(0).toLocaleUpperCase('tr-TR'))}</div>
      <div class="tx"><div class="t"><span>${esc(e.title)}</span>${e.fav ? ic('star') : ''}</div><div class="u">${esc(sub)}</div></div>
      <div class="fl">${pills.slice(0, 2).join('')}</div>
      ${S.view !== 'trash' && !S.selMode ? `<div class="qa">
        ${e.user ? `<button class="ib" data-qc="user" data-id="${e.id}" title="Kullanıcı adını kopyala">${ic('user')}</button>` : ''}
        ${e.pass ? `<button class="ib" data-qc="pass" data-id="${e.id}" title="Şifreyi kopyala">${ic('key')}</button>` : ''}</div>` : ''}
    </div>`;
  }
  body.innerHTML = html;
}

/* ---------- detay ---------- */
const FIELDS = { user: 'Kullanıcı adı', pass: 'Şifre', url: 'Web adresi / IP', pin: 'PIN / PUK', secret: 'Güvenlik sözcüğü', account: 'Müşteri / hesap no' };
const SECRET = new Set(['pass', 'pin', 'secret']);
const fval = (e, f) => (f.startsWith('cf:') ? (e.fields || [])[+f.slice(3)]?.v : e[f]);
const flabel = (e, f) => (f.startsWith('cf:') ? (e.fields || [])[+f.slice(3)]?.k || 'Alan' : FIELDS[f]);
function fieldRow(e, f, { secret = false, mono = false, meter = false } = {}) {
  const v = fval(e, f); if (!v) return '';
  const shown = !secret || S.reveal.has(f);
  const isUrl = f === 'url' && /^(https?:\/\/|www\.)/i.test(v);
  let extra = '';
  if (meter) { const s = strength(v); extra = `<div class="meter"><i class="m${s}"></i></div><div class="mlabel">${STR_LABEL[s]} · ${v.length} karakter${S.an.reused.has(e.id) ? ` · <b style="color:var(--amber)">${S.an.cnt.get(v) - 1} başka kayıtta da kullanılıyor</b>` : ''}</div>`; }
  return `<div class="f"><div class="grow"><div class="lb">${esc(flabel(e, f))}</div>
    <div class="v ${mono || secret ? 'mono' : ''}">${shown ? (isUrl ? `<a href="${esc(/^www\./i.test(v) ? 'https://' + v : v)}" target="_blank" rel="noopener noreferrer">${esc(v)}</a>` : esc(v)) : '••••••••••'}</div>${extra}</div>
    <div class="acts">
      ${secret ? `<button class="ib" data-act="reveal" data-f="${f}" title="${shown ? 'Gizle' : 'Göster'}">${ic(shown ? 'eyeOff' : 'eye')}</button>` : ''}
      ${isUrl ? `<button class="ib" data-act="open" data-f="${f}" title="Aç">${ic('ext')}</button>` : ''}
      <button class="ib" data-act="copy" data-f="${f}" title="Kopyala">${ic('copy')}</button>
    </div></div>`;
}
function renderDetail() {
  const pane = $('detailPane');
  if (isPage()) return renderPage();
  if (S.mode !== 'view') { if (!$('editForm')) renderForm(); return; }
  const e = S.sel && byId(S.sel);
  if (!e) return renderWelcome();
  const ty = typeOf(e), inTrash = e.deleted;
  const login = ['user', 'pass', 'url'].map((f) => fieldRow(e, f, { secret: SECRET.has(f), mono: f === 'user', meter: f === 'pass' })).join('');
  const more = ['pin', 'secret', 'account'].map((f) => fieldRow(e, f, { secret: SECRET.has(f), mono: true })).join('') +
    (e.fields || []).map((cf, i) => fieldRow(e, 'cf:' + i, { secret: !!cf.s })).join('');
  const hist = e.history || [];
  pane.innerHTML = `<div class="d-wrap">
    <div class="d-head">
      <button class="ib d-back" data-act="back">${ic('back')}</button>
      <div class="av lg t-${ty}">${ic(TYPES[ty].icon)}</div>
      <div class="tx"><h2 class="d-title">${esc(e.title)}</h2>
        <div class="d-sub"><span>${ic('folder', 'sm')} ${esc(e.group || 'Genel')}</span>
        ${e.importance === 'KRİTİK' ? '<span class="pill k">KRİTİK</span>' : e.importance === 'YÜKSEK' ? '<span class="pill y">YÜKSEK</span>' : ''}
        ${inTrash ? '<span class="pill w">Çöp kutusunda</span>' : ''}</div></div>
      <div class="d-acts">${inTrash
        ? `<button class="btn" data-act="restore">${ic('restore', 'sm')}Geri yükle</button><button class="btn danger" data-act="purge">${ic('trash', 'sm')}Kalıcı sil</button>`
        : `<button class="ib ${e.fav ? 'on' : ''}" data-act="fav" title="Favori (F)">${ic('star')}</button>
           <button class="ib" data-act="dup" title="Kopyasını oluştur">${ic('dup')}</button>
           <button class="ib" data-act="del" title="Sil (Del)">${ic('trash')}</button>
           <button class="btn primary" data-act="edit">${ic('edit', 'sm')}Düzenle</button>`}</div>
    </div>
    ${login ? `<div class="card"><div class="card-h">Giriş bilgileri</div>${login}</div>` : ''}
    ${more ? `<div class="card"><div class="card-h">Ek bilgiler</div>${more}</div>` : ''}
    ${e.notes ? `<div class="card"><div class="card-h">Notlar <button class="ib" data-act="copy" data-f="notes" title="Kopyala">${ic('copy', 'sm')}</button></div><div class="notes">${esc(e.notes)}</div></div>` : ''}
    ${(e.tags || []).length ? `<div class="card"><div class="card-h">Etiketler</div><div class="tags">${e.tags.map((t) => `<button class="pill tag" data-go="t:${esc(t)}">#${esc(t)}</button>`).join('')}</div></div>` : ''}
    ${hist.length ? `<div class="card hist"><div class="card-h">Şifre geçmişi (${hist.length}) <button class="btn sm ghost" data-act="hist">${S.showHist ? 'Gizle' : 'Göster'}</button></div>
      ${S.showHist ? hist.map((h, i) => `<div class="f"><div class="grow"><div class="lb">${fmtDT(h.d)} tarihine kadar</div><div class="v mono">${esc(h.p)}</div></div>
        <div class="acts"><button class="ib" data-act="copyHist" data-i="${i}" title="Kopyala">${ic('copy')}</button></div></div>`).join('') : ''}</div>` : ''}
    ${!login && !more && !e.notes ? '<div class="card"><div class="notes muted">Bu kayıtta bilgi yok.</div></div>' : ''}
    <div class="meta"><span>Oluşturma: ${fmtDate(e.created || e.updated)}</span><span>Son değişiklik: ${fmtDT(e.updated)}</span>${e.pass ? `<span>Şifre değişimi: ${fmtDate(passAge(e))}</span>` : ''}${recent[e.id] ? `<span>Son kullanım: ${fmtDT(recent[e.id])}</span>` : ''}</div>
  </div>`;
}
function renderWelcome() {
  const A = S.an;
  $('detailPane').innerHTML = `<div class="d-wrap">
    <h1 class="p-title">Hoş geldin</h1><p class="p-sub">${A.L.length} kayıt · ${Object.keys(A.groups).length} klasör · ${esc(S.sync.title || '')}</p>
    <div class="stats">
      <div class="stat" data-go="p:security"><div class="k">${ic('shield', 'sm')}Güvenlik puanı</div><div class="n">${A.score}</div><div class="d">100 üzerinden</div></div>
      <div class="stat" data-go="critical"><div class="k">${ic('alert', 'sm')}Kritik</div><div class="n">${A.crit.size}</div><div class="d">kayıt</div></div>
      <div class="stat" data-go="reused"><div class="k">${ic('copy', 'sm')}Tekrar</div><div class="n">${A.reused.size}</div><div class="d">aynı şifreyi paylaşan</div></div>
      <div class="stat" data-go="fav"><div class="k">${ic('star', 'sm')}Favori</div><div class="n">${A.fav}</div><div class="d">kayıt</div></div>
    </div>
    <div class="card"><div class="card-h">Klavye kısayolları</div>${shortcutsHtml()}</div>
  </div>`;
}
const shortcutsHtml = () => `<div class="keys">
  <kbd>/</kbd><span>Aramaya git</span><kbd>N</kbd><span>Yeni kayıt</span><kbd>↑ ↓</kbd><span>Listede gezin</span>
  <kbd>C</kbd><span>Seçili kaydın şifresini kopyala</span><kbd>U</kbd><span>Kullanıcı adını kopyala</span><kbd>E</kbd><span>Düzenle</span>
  <kbd>F</kbd><span>Favori yap / kaldır</span><kbd>Esc</kbd><span>Kapat / vazgeç</span><kbd>Ctrl+L</kbd><span>Kilitle</span></div>`;

/* ---------- form ---------- */
let formCF = [];
function renderForm() {
  const isNew = S.mode === 'new';
  const e = isNew ? { group: S.view.startsWith('g:') ? S.view.slice(2) : '', importance: 'NORMAL', tags: S.view.startsWith('t:') ? [S.view.slice(2)] : [], type: S.view.startsWith('ty:') ? S.view.slice(3) : '', fav: S.view === 'fav' } : byId(S.sel);
  if (!e) { S.mode = 'view'; return renderDetail(); }
  formCF = (e.fields || []).map((f) => ({ ...f }));
  const groups = Object.keys(S.an.groups).sort(cmp), allTags = Object.keys(S.an.tags).sort(cmp);
  const inp = (k, lbl, ph = '', mono = false) => `<div><label for="f_${k}">${lbl}</label><input id="f_${k}" value="${esc(e[k] || '')}" placeholder="${esc(ph)}" autocomplete="off" autocapitalize="off" spellcheck="false" ${mono ? 'style="font-family:var(--mono)"' : ''}></div>`;
  const ty = e.type || (isNew ? '' : typeOf(e));
  $('detailPane').innerHTML = `<div class="d-wrap form" id="editForm">
    <div class="d-head"><button class="ib d-back" data-act="cancel">${ic('back')}</button>
      <div class="tx"><h2 class="d-title">${isNew ? 'Yeni kayıt' : 'Düzenle'}</h2><div class="d-sub">${isNew ? 'Bilgileri gir, Kaydet’e bas.' : esc(e.title)}</div></div></div>
    <div class="card">
      <label for="f_title">Hizmet / sistem adı *</label><input id="f_title" value="${esc(e.title || '')}" placeholder="Örn. Akbank İnternet Şube" autocomplete="off">
      <div class="grid2">
        <div><label for="f_group">Klasör</label><input id="f_group" list="glist" value="${esc(e.group || '')}" placeholder="Örn. BANKA" autocomplete="off"><datalist id="glist">${groups.map((g) => `<option value="${esc(g)}">`).join('')}</datalist></div>
        <div><label for="f_type">Tür</label><select id="f_type"><option value="">Otomatik</option>${Object.entries(TYPES).map(([k, t]) => `<option value="${k}" ${e.type === k ? 'selected' : ''}>${t.label}</option>`).join('')}</select></div>
      </div>
      <label>Önem</label>
      <div class="seg" id="impSeg">${['NORMAL', 'YÜKSEK', 'KRİTİK'].map((o) => `<button type="button" data-imp="${o}" class="${(e.importance || 'NORMAL') === o ? 'on' : ''} ${o === 'KRİTİK' ? 'k' : o === 'YÜKSEK' ? 'y' : ''}">${o === 'NORMAL' ? 'Normal' : o === 'YÜKSEK' ? 'Yüksek' : 'Kritik'}</button>`).join('')}</div>
    </div>
    <div class="card">
      ${inp('user', 'Kullanıcı adı / e-posta', '', true)}
      <label for="f_pass">Şifre</label>
      <div class="pwfield"><input id="f_pass" value="${esc(e.pass || '')}" autocomplete="off" autocapitalize="off" spellcheck="false">
        <button type="button" class="btn" data-act="genFill" title="Güçlü şifre üret">${ic('dice', 'sm')}Üret</button>
        <button type="button" class="ib" data-act="genOpts" title="Üretici ayarları">${ic('sliders')}</button></div>
      <div class="meter"><i id="fMeter"></i></div><div class="mlabel" id="fMeterL"></div>
      <div id="genPop" class="gen-pop hidden">${genOptsHtml(true)}</div>
      ${inp('url', 'Web adresi / IP', 'https://…')}
    </div>
    <div class="card">
      <div class="grid2">${inp('pin', 'PIN / PUK', '', true)}${inp('secret', 'Güvenlik sözcüğü', '', true)}</div>
      ${inp('account', 'Müşteri / hesap no', '', true)}
      <label>Özel alanlar</label><div id="cfList"></div>
      <button type="button" class="btn sm" data-act="cfAdd" style="margin-top:8px">${ic('plus', 'sm')}Alan ekle</button>
    </div>
    <div class="card">
      <label for="f_tags">Etiketler <span class="muted">(virgülle ayır)</span></label><input id="f_tags" list="tlist" value="${esc((e.tags || []).join(', '))}" placeholder="örn. muhasebe, aylık" autocomplete="off"><datalist id="tlist">${allTags.map((t) => `<option value="${esc(t)}">`).join('')}</datalist>
      <label for="f_notes">Notlar</label><textarea id="f_notes">${esc(e.notes || '')}</textarea>
      <label style="display:flex;align-items:center;gap:8px;font-weight:600"><input type="checkbox" id="f_fav" ${e.fav ? 'checked' : ''}> Favorilere ekle</label>
    </div>
    <p class="err" id="fErr"></p>
    <div class="form-foot"><button type="button" class="btn" data-act="cancel">Vazgeç</button><button type="button" class="btn primary" data-act="saveForm">${ic('check', 'sm')}Kaydet <kbd style="margin-left:4px;background:transparent;color:#fff;border-color:rgba(255,255,255,.4)">Ctrl+S</kbd></button></div>
  </div>`;
  $('impSeg').dataset.val = e.importance || 'NORMAL';
  renderCF(); updMeter();
  if (isNew) setTimeout(() => $('f_title').focus(), 30);
}
function renderCF() {
  $('cfList').innerHTML = formCF.map((f, i) => `<div class="cf-row">
    <input data-cf="${i}" data-cfk="k" value="${esc(f.k)}" placeholder="Alan adı">
    <input data-cf="${i}" data-cfk="v" value="${esc(f.v)}" placeholder="Değer" style="font-family:var(--mono)">
    <label title="Gizli alan" style="display:flex;gap:4px;align-items:center;margin:0;font-weight:500"><input type="checkbox" data-cf="${i}" data-cfk="s" ${f.s ? 'checked' : ''}>Gizli</label>
    <button type="button" class="ib" data-act="cfDel" data-i="${i}" title="Kaldır">${ic('x')}</button></div>`).join('') || '<div class="muted" style="font-size:12.5px">Örn. “Vergi no”, “IBAN”, “Lisans anahtarı”.</div>';
}
function updMeter() {
  const p = $('f_pass') ? $('f_pass').value : ''; const s = strength(p);
  $('fMeter').className = s < 0 ? '' : 'm' + s;
  const dupN = p ? live().filter((x) => x.pass === p && x.id !== S.sel).length : 0;
  $('fMeterL').innerHTML = s < 0 ? '' : `${STR_LABEL[s]} · ${p.length} karakter${dupN ? ` · <b style="color:var(--amber)">${dupN} başka kayıtta da kullanılıyor</b>` : ''}`;
}
async function saveForm() {
  const v = (k) => $('f_' + k).value.trim();
  if (!v('title')) { $('fErr').textContent = 'Hizmet adı gerekli.'; $('f_title').focus(); return; }
  const isNew = S.mode === 'new', old = isNew ? null : byId(S.sel), now = Date.now();
  const pass = $('f_pass').value;
  const rec = {
    ...(old || {}), id: old ? old.id : crypto.randomUUID(), title: v('title'), group: v('group') || 'Genel', type: $('f_type').value,
    importance: $('impSeg').dataset.val || 'NORMAL', user: v('user'), pass, url: v('url'), pin: v('pin'), secret: v('secret'), account: v('account'),
    fields: formCF.filter((f) => f.k.trim() || f.v.trim()).map((f) => ({ k: f.k.trim(), v: f.v, s: !!f.s })),
    tags: [...new Set(v('tags').split(',').map((t) => t.trim()).filter(Boolean))], notes: $('f_notes').value.trim(), fav: $('f_fav').checked,
    created: old ? old.created || old.updated || now : now, updated: now,
  };
  if (old && old.pass && old.pass !== pass) { rec.history = [{ p: old.pass, d: now }, ...(old.history || [])].slice(0, 15); rec.passChanged = now; }
  else if (isNew && pass) rec.passChanged = now;
  if (old) Object.assign(old, rec); else S.data.entries.push(rec);
  S.sel = rec.id; S.mode = 'view'; S.reveal.clear(); S.mDetail = true;
  await save(); toast(isNew ? 'Kayıt eklendi' : 'Kaydedildi');
}

/* ---------- sayfalar ---------- */
function renderPage() {
  const p = S.view.slice(2), pane = $('detailPane');
  if (p === 'security') return renderSecurity(pane);
  if (p === 'generator') return renderGenerator(pane);
  if (p === 'settings') return renderSettings(pane);
}
function renderSecurity(pane) {
  const A = S.an, sc = A.score, col = sc >= 80 ? '#2e7d32' : sc >= 55 ? '#f9a825' : '#d32f2f';
  const stat = (v, icon, k, n, d) => `<div class="stat" data-go="${v}"><div class="k">${ic(icon, 'sm')}${k}</div><div class="n">${n}</div><div class="d">${d}</div></div>`;
  const top = [...A.crit].map(byId).filter((e) => A.weak.has(e.id) || A.reused.has(e.id)).sort((a, b) => cmp(a.title, b.title));
  pane.innerHTML = `<div class="d-wrap">
    <h1 class="p-title">Güvenlik raporu</h1><p class="p-sub">Şifrelerin cihazında analiz edilir; hiçbir yere gönderilmez.</p>
    <div class="card score"><div class="ring" style="--p:${sc};--c:${col}"><b>${sc}<small>/ 100</small></b></div>
      <div><div style="font-size:17px;font-weight:700">${sc >= 80 ? 'İyi durumda' : sc >= 55 ? 'İyileştirilmeli' : 'Risk yüksek'}</div>
      <div class="muted" style="margin-top:4px">${A.bad} kayıtta en az bir sorun var. En çok etkiyi <b>tekrar kullanılan</b> ve <b>zayıf</b> şifreleri değiştirmek sağlar. Önce kritik kayıtlardan başla.</div></div></div>
    <div class="stats">
      ${stat('reused', 'copy', 'Tekrar kullanılan', A.reused.size, 'aynı şifre birden çok kayıtta')}
      ${stat('weak', 'alert', 'Zayıf', A.weak.size, 'kısa veya tahmin edilebilir')}
      ${stat('old', 'clock', 'Eski', A.old.size, '1 yıldan uzun süredir aynı')}
      ${stat('critical', 'shield', 'Kritik', A.crit.size, 'önemi kritik işaretli')}
    </div>
    ${top.length ? `<div class="card"><div class="card-h">Öncelikli: sorunlu kritik kayıtlar (${top.length})</div>
      ${top.map((e) => `<div class="f" style="cursor:pointer" data-open-id="${e.id}"><div class="av t-${typeOf(e)}" style="width:30px;height:30px;flex-basis:30px;font-size:13px">${esc(e.title.charAt(0).toLocaleUpperCase('tr-TR'))}</div>
        <div class="grow"><div style="font-weight:600">${esc(e.title)}</div><div class="lb" style="margin:0">${esc(e.group || 'Genel')}</div></div>
        ${A.reused.has(e.id) ? '<span class="pill w">Tekrar</span>' : ''}${A.weak.has(e.id) ? '<span class="pill k">Zayıf</span>' : ''}</div>`).join('')}</div>` : ''}
    <div class="callout info">İpucu: Bir şifreyi değiştirdikten sonra kayıtta <b>Düzenle → Üret</b> ile yenisini oluştur. Eski şifre <b>Şifre geçmişi</b>nde saklanır.</div>
  </div>`;
}
const PASSWORDS_WORDS = 'elma kalem deniz bulut kitap masa orman nehir kartal yildiz gunes toprak demir bakir kablo vida somun priz sigorta pano lamba anahtar kapi pencere bahce cicek limon portakal kiraz cilek armut zeytin findik ceviz badem incir dut erik kavun karpuz domates biber patates sogan havuc lahana marul tavuk kopek kedi aslan kaplan zebra panda balina yunus martı serce kumru leylek atlas harita pusula fener liman kopru kule saray kale cami cesme vadi tepe dag ova yayla gol koy ada burun sahil kumsal dalga ruzgar firtina yagmur kar dolu simsek gokkusagi bulmaca satranc dama tavla kart zar top raket kayak kano yelken pilot kaptan doktor ogretmen muhendis mimar ressam yazar sair muzik piyano gitar keman davul flut'.split(' ');
function rnd(n) { const lim = Math.floor(0x100000000 / n) * n; const a = new Uint32Array(1); do crypto.getRandomValues(a); while (a[0] >= lim); return a[0] % n; }
function genPw(o = prefs.gen) {
  if (o.mode === 'words') {
    const w = []; for (let i = 0; i < (o.words || 4); i++) { let x = PASSWORDS_WORDS[rnd(PASSWORDS_WORDS.length)]; if (o.upper) x = x[0].toUpperCase() + x.slice(1); w.push(x); }
    return w.join('-') + (o.digit ? '-' + (10 + rnd(90)) : '');
  }
  const sets = [];
  if (o.lower) sets.push(o.noAmb ? 'abcdefghijkmnpqrstuvwxyz' : 'abcdefghijklmnopqrstuvwxyz');
  if (o.upper) sets.push(o.noAmb ? 'ABCDEFGHJKLMNPQRSTUVWXYZ' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
  if (o.digit) sets.push(o.noAmb ? '23456789' : '0123456789'); if (o.sym) sets.push('!@#$%*-_+=?.');
  if (!sets.length) sets.push('abcdefghijkmnpqrstuvwxyz');
  const all = sets.join('');
  const len = Math.max(o.len, sets.length);
  const ch = sets.map((s) => s[rnd(s.length)]);
  while (ch.length < len) ch.push(all[rnd(all.length)]);
  for (let i = ch.length - 1; i > 0; i--) { const j = rnd(i + 1); [ch[i], ch[j]] = [ch[j], ch[i]]; }
  return ch.join('');
}
function genOptsHtml(compact) {
  const o = prefs.gen, cb = (k, l) => `<label><input type="checkbox" data-gen="${k}" ${o[k] ? 'checked' : ''}>${l}</label>`;
  return `<div class="seg" style="margin-bottom:8px">${[['random', 'Rastgele karakter'], ['words', 'Kelimelerden']].map(([k, l]) => `<button type="button" data-genmode="${k}" class="${o.mode === k ? 'on' : ''}">${l}</button>`).join('')}</div>
    ${o.mode === 'words'
      ? `<div class="gen-row"><span style="width:90px">Kelime: <b>${o.words}</b></span><input type="range" min="3" max="8" value="${o.words}" data-gen="words" style="flex:1"></div>
         <div class="gen-row">${cb('upper', 'Büyük harfle başlat')}${cb('digit', 'Sayı ekle')}</div>`
      : `<div class="gen-row"><span style="width:90px">Uzunluk: <b>${o.len}</b></span><input type="range" min="8" max="64" value="${o.len}" data-gen="len" style="flex:1"></div>
         <div class="gen-row" style="flex-wrap:wrap">${cb('upper', 'A-Z')}${cb('lower', 'a-z')}${cb('digit', '0-9')}${cb('sym', '!@#$')}${cb('noAmb', 'Karışanları çıkar (I l 1 O 0)')}</div>`}
    ${compact ? `<div class="gen-row"><button type="button" class="btn sm" data-act="genFill">${ic('refresh', 'sm')}Yeniden üret</button></div>` : ''}`;
}
function colorPw(p) { return esc(p).replace(/(\d+)|([^\w\s&;#]+|&amp;|&lt;|&gt;|&quot;|&#39;)/g, (m, d, s) => (d ? `<span class="d">${d}</span>` : `<span class="s">${m}</span>`)); }
function renderGenerator(pane) {
  if (!S.genOut) S.genOut = genPw();
  const s = strength(S.genOut);
  pane.innerHTML = `<div class="d-wrap">
    <h1 class="p-title">Şifre üretici</h1><p class="p-sub">Tahmin edilemeyen, güçlü şifreler. Üretilen şifre cihazdan çıkmaz.</p>
    <div class="card"><div class="gen-out" id="genOut">${colorPw(S.genOut)}</div>
      <div style="padding:0 18px 14px"><div class="meter" style="max-width:none"><i class="m${s}"></i></div><div class="mlabel">${STR_LABEL[s]} · ${S.genOut.length} karakter</div></div>
      <div style="display:flex;gap:8px;justify-content:center;padding:0 16px 18px">
        <button class="btn" data-act="genNew">${ic('refresh', 'sm')}Yeniden üret</button>
        <button class="btn primary" data-act="genCopy">${ic('copy', 'sm')}Kopyala</button></div></div>
    <div class="card" style="padding:14px 16px">${genOptsHtml(false)}</div>
    ${S.genHist.length ? `<div class="card"><div class="card-h">Bu oturumda üretilenler</div>${S.genHist.map((p, i) => `<div class="f"><div class="grow v mono">${esc(p)}</div><div class="acts"><button class="ib" data-act="genHistCopy" data-i="${i}">${ic('copy')}</button></div></div>`).join('')}</div>` : ''}
  </div>`;
}
function renderSettings(pane) {
  const row = (t, d, ctl) => `<div class="set-row"><div class="grow"><div class="t">${t}</div><div class="d">${d}</div></div>${ctl}</div>`;
  const sel = (id, opts, cur) => `<select id="${id}">${opts.map(([v, l]) => `<option value="${v}" ${String(cur) === String(v) ? 'selected' : ''}>${l}</option>`).join('')}</select>`;
  pane.innerHTML = `<div class="d-wrap">
    <h1 class="p-title">Ayarlar</h1><p class="p-sub">${S.an.L.length} kayıt · Drive: ${esc(S.sync.title)}</p>
    <div class="card"><div class="card-h">Görünüm ve güvenlik (bu cihaz)</div>
      ${row('Tema', 'Açık, koyu ya da cihaz ayarına göre', sel('pTheme', [['system', 'Sistem'], ['light', 'Açık'], ['dark', 'Koyu']], prefs.theme))}
      ${row('Otomatik kilit', 'Bu süre işlem yapılmazsa kasa kilitlenir', sel('pLock', [[1, '1 dakika'], [5, '5 dakika'], [15, '15 dakika'], [30, '30 dakika'], [60, '1 saat']], prefs.lockMin))}
      ${row('Panoyu temizle', 'Kopyalanan şifre bu süre sonra panodan silinir', sel('pClip', [[15, '15 saniye'], [30, '30 saniye'], [60, '1 dakika'], [120, '2 dakika']], prefs.clipSec))}
    </div>
    <div class="card"><div class="card-h">Kasa</div>
      ${row('Şimdi eşitle', 'Google Drive ile hemen eşitle', `<button class="btn" data-act="sync">${ic('refresh', 'sm')}Eşitle</button>`)}
      ${row('Ana şifreyi değiştir', 'Diğer cihazlarda yeni şifreyle giriş yapman gerekir', `<button class="btn" data-act="changePw">${ic('key', 'sm')}Değiştir</button>`)}
      ${row('Şifreli yedek indir', 'Kasanın şifreli kopyası (.json). Ana şifre olmadan açılamaz.', `<button class="btn" data-act="backup">${ic('download', 'sm')}İndir</button>`)}
      ${row('CSV içe aktar', 'Başlıklar: grup, baslik, kullanici, sifre, pin, guvenliksozcugu, hesapno, link, not, onem, etiketler', `<label class="btn filebtn">${ic('upload', 'sm')}Dosya seç<input type="file" id="csvIn" accept=".csv,text/csv"></label>`)}
      ${row('Kilitle', 'Kasayı hemen kilitle', `<button class="btn" data-act="lock">${ic('lock', 'sm')}Kilitle</button>`)}
    </div>
    <div class="card m-hide"><div class="card-h">Klavye kısayolları</div>${shortcutsHtml()}</div>
    <p class="muted" style="font-size:12px;text-align:center">Şifre Kasası v2 · AES-256-GCM · PBKDF2 600.000 tur · Veriler yalnızca senin Google Drive'ında</p>
  </div>`;
  $('pTheme').onchange = (ev) => { prefs.theme = ev.target.value; savePrefs(); applyTheme(); };
  $('pLock').onchange = (ev) => { prefs.lockMin = +ev.target.value; savePrefs(); toast('Kaydedildi'); };
  $('pClip').onchange = (ev) => { prefs.clipSec = +ev.target.value; savePrefs(); toast('Kaydedildi'); };
  $('csvIn').onchange = importCSV;
}

/* ================= işlemler ================= */
let clipTimer = null;
async function copy(text, label, id) {
  if (!text) return;
  try { await navigator.clipboard.writeText(text); }
  catch { const ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', ''); ta.style.cssText = 'position:fixed;opacity:0'; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); }
  toast(`${label} kopyalandı`, null, true);
  if (id) touchRecent(id);
  clearTimeout(clipTimer);
  clipTimer = setTimeout(() => { if (document.hasFocus()) navigator.clipboard.writeText('').catch(() => {}); }, prefs.clipSec * 1000);
}
let toastT = null;
function toast(msg, action, ok) {
  const t = $('toast');
  t.innerHTML = `${ok ? ic('check') : ''}<span>${esc(msg)}</span>${action ? `<button class="btn sm" style="margin-left:6px;background:#3d414a;border-color:#555;color:#fff">${esc(action.label)}</button>` : ''}`;
  t.classList.remove('hidden');
  if (action) t.querySelector('button').onclick = () => { t.classList.add('hidden'); action.fn(); };
  clearTimeout(toastT); toastT = setTimeout(() => t.classList.add('hidden'), action ? 6000 : 2200);
}
function openModal(html, onClick) {
  $('modalCard').innerHTML = html; $('modal').classList.remove('hidden');
  $('modalCard').onclick = onClick || null;
  const f = $('modalCard').querySelector('input,select'); if (f) setTimeout(() => f.focus(), 30);
}
function closeModal() { $('modal').classList.add('hidden'); $('modalCard').innerHTML = ''; }
$('modal').onclick = (ev) => { if (ev.target.id === 'modal') closeModal(); };

function snapshot(ids) { return ids.map((id) => ({ ...byId(id) })); }
function undoTo(snap) { return async () => { for (const s of snap) { const e = byId(s.id); if (e) { Object.keys(e).forEach((k) => delete e[k]); Object.assign(e, s, { updated: Date.now() }); } } await save(); toast('Geri alındı'); }; }
async function softDelete(ids) {
  const snap = snapshot(ids), now = Date.now();
  for (const id of ids) Object.assign(byId(id), { deleted: true, deletedAt: now, updated: now });
  if (ids.includes(S.sel)) { S.sel = null; S.mDetail = false; }
  S.checked.clear(); S.selMode = false;
  await save(); toast(`${ids.length} kayıt çöp kutusuna taşındı`, { label: 'Geri al', fn: undoTo(snap) });
}
function confirmBox(title, text, okLabel, fn, danger = true) {
  openModal(`<h3>${esc(title)}</h3><p class="muted">${text}</p><div class="row-btns"><button class="btn" data-m="no">Vazgeç</button><button class="btn ${danger ? 'danger' : 'primary'}" data-m="yes">${esc(okLabel)}</button></div>`,
    (ev) => { const m = ev.target.closest('[data-m]'); if (!m) return; closeModal(); if (m.dataset.m === 'yes') fn(); });
}
function bulkModal(kind) {
  const ids = [...S.checked];
  if (kind === 'move') {
    openModal(`<h3>${ids.length} kaydı taşı</h3><label class="muted" style="font-size:12px">Hedef klasör (yeni ad da yazabilirsin)</label><input id="mIn" list="mList" placeholder="Klasör adı"><datalist id="mList">${Object.keys(S.an.groups).sort(cmp).map((g) => `<option value="${esc(g)}">`).join('')}</datalist>
      <div class="row-btns"><button class="btn" data-m="no">Vazgeç</button><button class="btn primary" data-m="yes">Taşı</button></div>`, async (ev) => {
      const m = ev.target.closest('[data-m]'); if (!m) return; const g = $('mIn').value.trim(); closeModal();
      if (m.dataset.m !== 'yes' || !g) return; const snap = snapshot(ids), now = Date.now();
      ids.forEach((id) => Object.assign(byId(id), { group: g, updated: now })); S.checked.clear(); await save(); toast(`${ids.length} kayıt “${g}” klasörüne taşındı`, { label: 'Geri al', fn: undoTo(snap) });
    });
  } else if (kind === 'tag') {
    openModal(`<h3>${ids.length} kayda etiket ekle</h3><input id="mIn" list="mList" placeholder="Etiket"><datalist id="mList">${Object.keys(S.an.tags).sort(cmp).map((g) => `<option value="${esc(g)}">`).join('')}</datalist>
      <div class="row-btns"><button class="btn" data-m="rm">Bu etiketi kaldır</button><button class="btn primary" data-m="yes">Ekle</button></div>`, async (ev) => {
      const m = ev.target.closest('[data-m]'); if (!m) return; const t = $('mIn').value.trim().replace(/^#/, ''); if (!t) return; closeModal();
      const snap = snapshot(ids), now = Date.now();
      ids.forEach((id) => { const e = byId(id); const s = new Set(e.tags || []); m.dataset.m === 'rm' ? s.delete(t) : s.add(t); e.tags = [...s]; e.updated = now; });
      S.checked.clear(); await save(); toast(m.dataset.m === 'rm' ? 'Etiket kaldırıldı' : `#${t} eklendi`, { label: 'Geri al', fn: undoTo(snap) });
    });
  } else if (kind === 'imp') {
    openModal(`<h3>${ids.length} kaydın önemi</h3><div class="row-btns" style="justify-content:stretch">${['NORMAL', 'YÜKSEK', 'KRİTİK'].map((o) => `<button class="btn" style="flex:1" data-m="${o}">${o}</button>`).join('')}</div>`, async (ev) => {
      const m = ev.target.closest('[data-m]'); if (!m) return; closeModal(); const snap = snapshot(ids), now = Date.now();
      ids.forEach((id) => Object.assign(byId(id), { importance: m.dataset.m, updated: now })); S.checked.clear(); await save(); toast('Önem güncellendi', { label: 'Geri al', fn: undoTo(snap) });
    });
  }
}
function changePwModal() {
  openModal(`<h3>Ana şifreyi değiştir</h3><p class="muted" style="font-size:13px">Değişiklikten sonra diğer cihazlarda yeni şifreyle giriş yapman gerekir.</p>
    <label class="muted" style="font-size:12px">Mevcut ana şifre</label><input id="c0" type="password" autocomplete="current-password">
    <label class="muted" style="font-size:12px;display:block;margin-top:8px">Yeni ana şifre (en az 12 karakter)</label><input id="c1" type="password" autocomplete="new-password">
    <label class="muted" style="font-size:12px;display:block;margin-top:8px">Yeni ana şifre tekrar</label><input id="c2" type="password" autocomplete="new-password">
    <p class="err" id="cErr"></p><div class="row-btns"><button class="btn" data-m="no">Vazgeç</button><button class="btn primary" data-m="yes">Değiştir</button></div>`, async (ev) => {
    const m = ev.target.closest('[data-m]'); if (!m) return; if (m.dataset.m === 'no') return closeModal();
    try { const k = await deriveKey($('c0').value, S.salt, CFG.iter); const f = JSON.parse(localStorage.getItem(CACHE_KEY)); await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, k, unb64(f.ct)); }
    catch { return ($('cErr').textContent = 'Mevcut ana şifre yanlış.'); }
    const a = $('c1').value, b = $('c2').value;
    if (a.length < 12) return ($('cErr').textContent = 'En az 12 karakter.'); if (a !== b) return ($('cErr').textContent = 'Şifreler aynı değil.');
    S.salt = crypto.getRandomValues(new Uint8Array(16)); S.key = await deriveKey(a, S.salt, CFG.iter);
    closeModal(); await save(); toast('Ana şifre değiştirildi');
  });
}
function backup() {
  const text = localStorage.getItem(CACHE_KEY); if (!text) return toast('Yedek bulunamadı');
  const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  a.download = `sifre-kasasi-yedek-${new Date().toISOString().slice(0, 10)}.json`; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000); toast('Şifreli yedek indirildi', null, true);
}
async function importCSV(ev) {
  const file = ev.target.files[0]; ev.target.value = ''; if (!file) return;
  try {
    const rows = parseCSV(await file.text());
    const head = rows.shift().map((h) => norm(h).trim());
    const col = (names) => head.findIndex((h) => names.includes(h));
    const ix = { group: col(['grup', 'group', 'klasör', 'folder']), title: col(['baslik', 'başlık', 'title', 'hizmet', 'name']), user: col(['kullanici', 'kullanıcı', 'username', 'user', 'login_username']),
      pass: col(['sifre', 'şifre', 'password', 'login_password']), pin: col(['pin']), secret: col(['guvenliksozcugu', 'güvenlik sözcüğü', 'secret']),
      account: col(['hesapno', 'account']), url: col(['link', 'url', 'login_uri']), notes: col(['not', 'notes']), importance: col(['onem', 'önem', 'importance']), tags: col(['etiketler', 'etiket', 'tags']) };
    if (ix.title < 0) throw new Error('CSV başlıkları tanınmadı');
    const now = Date.now(); let n = 0;
    for (const r of rows) {
      const g = (k) => (ix[k] >= 0 ? (r[ix[k]] || '').trim() : '');
      if (!g('title')) continue;
      S.data.entries.push({ id: crypto.randomUUID(), title: g('title'), group: g('group') || 'Genel', user: g('user'), pass: ix.pass >= 0 ? r[ix.pass] || '' : '',
        pin: g('pin'), secret: g('secret'), account: g('account'), url: g('url'), notes: g('notes'), importance: g('importance') || 'NORMAL',
        tags: g('tags') ? g('tags').split(/[,;]/).map((t) => t.trim()).filter(Boolean) : [], created: now, updated: now });
      n++;
    }
    await save(); toast(`${n} kayıt içe aktarıldı. CSV dosyasını şimdi sil.`);
  } catch (e) { toast('İçe aktarılamadı: ' + e.message); }
}
function parseCSV(text) {
  text = text.replace(/^﻿/, '');
  const rows = []; let row = [], f = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"') q = true; else if (c === ',') { row.push(f); f = ''; }
    else if (c === '\n') { row.push(f); rows.push(row); row = []; f = ''; } else if (c !== '\r') f += c;
  }
  if (f || row.length) { row.push(f); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim()));
}
function selectEntry(id, mobileOpen = true) {
  if (S.mode !== 'view') { S.mode = 'view'; }
  if (S.sel !== id) { S.reveal.clear(); S.showHist = false; }
  S.sel = id; if (mobileOpen) S.mDetail = true;
  document.querySelectorAll('#listBody .row').forEach((r) => r.classList.toggle('on', r.dataset.id === id));
  $('shell').classList.toggle('detail', S.mDetail && !isPage());
  renderDetail();
}
function startNew() { if (isPage()) S.view = 'all'; S.mode = 'new'; S.mDetail = true; S.sel = null; $('detailPane').innerHTML = ''; renderAll(); }
function startEdit() { if (!S.sel) return; S.mode = 'edit'; S.mDetail = true; $('detailPane').innerHTML = ''; renderDetail(); }
function cancelEdit() { const wasNew = S.mode === 'new'; S.mode = 'view'; if (wasNew) S.mDetail = false; $('detailPane').innerHTML = ''; renderAll(); }
async function toggleFav(e) { e.fav = !e.fav; e.updated = Date.now(); await save(); toast(e.fav ? 'Favorilere eklendi' : 'Favorilerden çıkarıldı'); }
function applyTheme() {
  const dark = prefs.theme === 'dark' || (prefs.theme === 'system' && matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  document.querySelector('meta[name=theme-color]').content = dark ? '#121417' : '#3a3d45';
}
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);

/* ================= olaylar ================= */
async function handleAct(act, el) {
  const e = S.sel && byId(S.sel);
  switch (act) {
    case 'new': return startNew();
    case 'edit': return startEdit();
    case 'cancel': return cancelEdit();
    case 'saveForm': return saveForm();
    case 'back': S.mDetail = false; S.mode = 'view'; return renderAll();
    case 'lock': return showLock();
    case 'sync': return userSync();
    case 'drawer': S.drawer = !S.drawer; return $('shell').classList.toggle('drawer', S.drawer);
    case 'selMode': S.selMode = !S.selMode; S.checked.clear(); renderListHead(); return renderListBody();
    case 'checkAll': { const all = S.listIds.every((id) => S.checked.has(id)); S.checked = all ? new Set() : new Set(S.listIds); renderListHead(); return renderListBody(); }
    case 'bulkMove': return bulkModal('move');
    case 'bulkTag': return bulkModal('tag');
    case 'bulkImp': return bulkModal('imp');
    case 'bulkFav': { const ids = [...S.checked], snap = snapshot(ids), now = Date.now(); ids.forEach((id) => Object.assign(byId(id), { fav: true, updated: now })); S.checked.clear(); await save(); return toast('Favorilere eklendi', { label: 'Geri al', fn: undoTo(snap) }); }
    case 'bulkDel': { const ids = [...S.checked]; return confirmBox('Kayıtları sil', `${ids.length} kayıt çöp kutusuna taşınacak. ${CFG.trashDays} gün içinde geri yükleyebilirsin.`, 'Çöpe taşı', () => softDelete(ids)); }
    case 'emptyTrash': { const t = trash(); if (!t.length) return; return confirmBox('Çöp kutusunu boşalt', `${t.length} kayıt <b>kalıcı olarak</b> silinecek. Bu işlem geri alınamaz.`, 'Kalıcı sil', async () => { t.forEach(wipe); S.sel = null; await save(); toast('Çöp kutusu boşaltıldı'); }); }
    case 'reveal': { const f = el.dataset.f; S.reveal.has(f) ? S.reveal.delete(f) : S.reveal.add(f); if (S.reveal.has(f)) touchRecent(e.id); return renderDetail(); }
    case 'copy': return copy(fval(e, el.dataset.f), el.dataset.f === 'notes' ? 'Not' : flabel(e, el.dataset.f), e.id);
    case 'open': { const v = fval(e, el.dataset.f); touchRecent(e.id); return window.open(/^www\./i.test(v) ? 'https://' + v : v, '_blank', 'noopener,noreferrer'); }
    case 'fav': return toggleFav(e);
    case 'dup': { const now = Date.now(); const c = { ...JSON.parse(JSON.stringify(e)), id: crypto.randomUUID(), title: e.title + ' (kopya)', history: [], created: now, updated: now, fav: false }; S.data.entries.push(c); S.sel = c.id; await save(); return toast('Kopyası oluşturuldu'); }
    case 'del': return softDelete([e.id]);
    case 'restore': { e.deleted = false; delete e.deletedAt; e.updated = Date.now(); await save(); return toast('Geri yüklendi'); }
    case 'purge': return confirmBox('Kalıcı sil', `“${esc(e.title)}” kalıcı olarak silinecek. Geri alınamaz.`, 'Kalıcı sil', async () => { wipe(e); S.sel = null; S.mDetail = false; await save(); toast('Kalıcı silindi'); });
    case 'hist': S.showHist = !S.showHist; return renderDetail();
    case 'copyHist': return copy(e.history[+el.dataset.i].p, 'Eski şifre');
    case 'genFill': $('f_pass').value = genPw(); updMeter(); return;
    case 'genOpts': return $('genPop').classList.toggle('hidden');
    case 'cfAdd': formCF.push({ k: '', v: '', s: false }); renderCF(); return document.querySelector(`[data-cf="${formCF.length - 1}"]`).focus();
    case 'cfDel': formCF.splice(+el.dataset.i, 1); return renderCF();
    case 'genNew': S.genOut = genPw(); S.genHist = [S.genOut, ...S.genHist.filter((x) => x !== S.genOut)].slice(0, 8); return renderPage();
    case 'genCopy': S.genHist = [S.genOut, ...S.genHist.filter((x) => x !== S.genOut)].slice(0, 8); copy(S.genOut, 'Şifre'); return renderPage();
    case 'genHistCopy': return copy(S.genHist[+el.dataset.i], 'Şifre');
    case 'changePw': return changePwModal();
    case 'backup': return backup();
  }
}
function onClick(ev) {
  const t = ev.target;
  const ck = t.closest('[data-ck]'); if (ck) { ev.stopPropagation(); ck.checked ? S.checked.add(ck.dataset.ck) : S.checked.delete(ck.dataset.ck); const b = $('listPane').querySelector('.bulk b'); renderListHead(); renderListBody(); return; }
  const qc = t.closest('[data-qc]'); if (qc) { ev.stopPropagation(); const e = byId(qc.dataset.id); return copy(e[qc.dataset.qc], qc.dataset.qc === 'pass' ? 'Şifre' : 'Kullanıcı adı', e.id); }
  const g = t.closest('[data-go]'); if (g) return go(g.dataset.go);
  const imp = t.closest('[data-imp]'); if (imp) { $('impSeg').dataset.val = imp.dataset.imp; $('impSeg').querySelectorAll('button').forEach((b) => b.classList.toggle('on', b === imp)); return; }
  const gm = t.closest('[data-genmode]'); if (gm) { prefs.gen.mode = gm.dataset.genmode; savePrefs(); return refreshGenUI(); }
  const oi = t.closest('[data-open-id]'); if (oi) { S.view = 'all'; S.sel = oi.dataset.openId; S.mDetail = true; return renderAll(); }
  const a = t.closest('[data-act]'); if (a) return handleAct(a.dataset.act, a);
  const row = t.closest('.row[data-id]'); if (row) { if (S.selMode) { const id = row.dataset.id; S.checked.has(id) ? S.checked.delete(id) : S.checked.add(id); renderListHead(); return renderListBody(); } return selectEntry(row.dataset.id); }
}
function refreshGenUI() {
  if (isPage() && S.view === 'p:generator') { S.genOut = genPw(); return renderPage(); }
  const pop = $('genPop'); if (pop) { pop.innerHTML = genOptsHtml(true); $('f_pass').value = genPw(); updMeter(); }
}
function onInput(ev) {
  const t = ev.target;
  if (t.id === 'q') { S.query = t.value; return renderListBody(); }
  if (t.id === 'f_pass') return updMeter();
  if (t.dataset.cf !== undefined) { const f = formCF[+t.dataset.cf]; if (t.dataset.cfk === 's') f.s = t.checked; else f[t.dataset.cfk] = t.value; return; }
  if (t.dataset.gen) { const k = t.dataset.gen; prefs.gen[k] = t.type === 'checkbox' ? t.checked : +t.value; savePrefs(); if (t.type === 'range') { t.previousElementSibling.querySelector('b').textContent = t.value; } if (ev.type === 'change' || t.type === 'range') refreshGenUISoft(t); }
}
function refreshGenUISoft(src) {
  if (S.view === 'p:generator') { S.genOut = genPw(); const s = strength(S.genOut); $('genOut').innerHTML = colorPw(S.genOut); const m = $('genOut').parentElement.querySelector('.meter i'); m.className = 'm' + s; $('genOut').parentElement.querySelector('.mlabel').textContent = `${STR_LABEL[s]} · ${S.genOut.length} karakter`; if (src.type === 'checkbox') renderPage(); }
  else if ($('f_pass')) { $('f_pass').value = genPw(); updMeter(); }
}
['side', 'listPane', 'detailPane', 'tabbar'].forEach((id) => { $(id).addEventListener('click', onClick); $(id).addEventListener('input', onInput); $(id).addEventListener('change', (ev) => { if (ev.target.id === 'sortSel') { prefs.sort = ev.target.value; savePrefs(); return renderListBody(); } if (ev.target.type === 'checkbox' && !ev.target.dataset.ck) onInput(ev); }); });
$('scrim').onclick = () => { S.drawer = false; $('shell').classList.remove('drawer'); };

document.addEventListener('keydown', (ev) => {
  if (!S.key) return;
  const inField = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'l') { ev.preventDefault(); return showLock(); }
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 's' && S.mode !== 'view') { ev.preventDefault(); return saveForm(); }
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') { ev.preventDefault(); if (isPage()) go('all'); return $('q') && $('q').focus(); }
  if (ev.key === 'Escape') {
    if (!$('modal').classList.contains('hidden')) return closeModal();
    if (S.mode !== 'view') return cancelEdit();
    if (inField) { document.activeElement.blur(); return; }
    if (S.drawer) { S.drawer = false; return $('shell').classList.remove('drawer'); }
    if (S.selMode) return handleAct('selMode');
    if (S.mDetail) return handleAct('back');
    return;
  }
  if (inField || ev.ctrlKey || ev.metaKey || ev.altKey || !$('modal').classList.contains('hidden') || S.mode !== 'view') return;
  const k = ev.key.toLowerCase(), e = S.sel && byId(S.sel);
  if (k === '/') { ev.preventDefault(); if (isPage()) go('all'); return $('q') && $('q').focus(); }
  if (k === 'n') { ev.preventDefault(); return startNew(); }
  if ((k === 'arrowdown' || k === 'arrowup') && !isPage() && S.listIds.length) {
    ev.preventDefault(); let i = S.listIds.indexOf(S.sel); i = k === 'arrowdown' ? Math.min(S.listIds.length - 1, i + 1) : Math.max(0, i - 1);
    selectEntry(S.listIds[i], false); const r = document.querySelector(`#listBody .row[data-id="${S.listIds[i]}"]`); if (r) r.scrollIntoView({ block: 'nearest' }); return;
  }
  if (!e || e.deleted) return;
  if (k === 'c') return copy(e.pass, 'Şifre', e.id);
  if (k === 'u') return copy(e.user, 'Kullanıcı adı', e.id);
  if (k === 'e') { ev.preventDefault(); return startEdit(); }
  if (k === 'f') return toggleFav(e);
  if (k === 'delete') return softDelete([e.id]);
});

/* ================= başlangıç ================= */
applyTheme();
if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
showLock();
