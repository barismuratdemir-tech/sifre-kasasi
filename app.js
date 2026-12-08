'use strict';
/* Şifre Kasası — tek sayfa uygulama.
   Veri: Google Drive'da tek dosya (molwex-sifre-kasasi.json), içeriği ana şifreyle AES-GCM şifreli.
   Anahtar: PBKDF2-SHA256 (600.000 tur). Sunucu yok; şifre çözme yalnızca cihazda. */

const CFG = {
  clientId: '617460639717-7g8tp049kcqe2m3f8kmtbapq3dqphvnb.apps.googleusercontent.com',
  scope: 'https://www.googleapis.com/auth/drive.file',
  fileName: 'molwex-sifre-kasasi.json',
  iter: 600000,
  autoLockMs: 5 * 60 * 1000,
  clipClearMs: 30 * 1000,
};
const CACHE_KEY = 'kasa.cache.v1';     // şifreli dosyanın son kopyası (çevrimdışı okuma için)
const FILEID_KEY = 'kasa.fileId.v1';

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

const S = {
  token: null, tokenExp: 0, tokenClient: null,
  fileId: localStorage.getItem(FILEID_KEY) || null,
  remoteVersion: null,
  key: null, salt: null,
  data: null,              // {entries:[...], updated}
  group: '*', query: '',
  dirty: false, syncing: false,
  lastAct: Date.now(),
};

/* ---------------- kripto ---------------- */
async function deriveKey(pw, salt, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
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
  try { pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, key, unb64(f.ct)); }
  catch { throw new Error('Ana şifre yanlış'); }
  return { key, salt, data: JSON.parse(dec.decode(pt)) };
}
async function openWithKey(text) {
  const f = JSON.parse(text);
  if (b64(S.salt) !== f.salt) throw new Error('Kasa başka bir ana şifreyle değiştirilmiş, yeniden giriş yap');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, S.key, unb64(f.ct));
  return JSON.parse(dec.decode(pt));
}

/* ---------------- Google oturum ---------------- */
const gisLoaded = () => !!(window.google && google.accounts && google.accounts.oauth2);
const tokenValid = () => S.token && Date.now() < S.tokenExp - 60000;
/* fromUser=true yalnızca bir dokunuş/tıklama içinden çağrılmalı (iPhone açılır pencereyi başka türlü engeller) */
function getToken(fromUser = false) {
  return new Promise((resolve, reject) => {
    if (tokenValid()) return resolve(S.token);
    if (!fromUser) return reject(new Error('Google oturumu yenilenmeli (üstteki ● işaretine dokun)'));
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

/* ---------------- Drive dosyası ---------------- */
const DRV = 'https://www.googleapis.com/drive/v3/files';
const UPL = 'https://www.googleapis.com/upload/drive/v3/files';
async function findFile() {
  const q = encodeURIComponent(`name='${CFG.fileName}' and trashed=false`);
  const r = await api(`${DRV}?q=${q}&spaces=drive&fields=files(id,version,modifiedTime)&orderBy=modifiedTime desc`);
  const j = await r.json();
  return j.files && j.files[0] ? j.files[0] : null;
}
async function downloadFile(id) {
  const r = await api(`${DRV}/${id}?alt=media`);
  const text = await r.text();
  const m = await (await api(`${DRV}/${id}?fields=version`)).json();
  return { text, version: m.version };
}
async function remoteVersion(id) {
  const m = await (await api(`${DRV}/${id}?fields=version`)).json();
  return m.version;
}
async function createFile(text) {
  const b = 'kasa' + Math.random().toString(36).slice(2);
  const body = `--${b}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n` +
    JSON.stringify({ name: CFG.fileName, mimeType: 'application/json', description: 'Şifre Kasası (şifreli)' }) +
    `\r\n--${b}\r\nContent-Type: application/json\r\n\r\n${text}\r\n--${b}--`;
  const r = await api(`${UPL}?uploadType=multipart&fields=id,version`, { method: 'POST', headers: { 'Content-Type': 'multipart/related; boundary=' + b }, body });
  return r.json();
}
async function updateFile(id, text) {
  const r = await api(`${UPL}/${id}?uploadType=media&fields=id,version`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: text });
  return r.json();
}

/* ---------------- birleştirme (iki cihaz aynı anda değiştirirse) ---------------- */
function merge(local, remote) {
  const map = new Map();
  for (const e of remote.entries || []) map.set(e.id, e);
  for (const e of local.entries || []) {
    const o = map.get(e.id);
    if (!o || (e.updated || 0) >= (o.updated || 0)) map.set(e.id, e);
  }
  return { entries: [...map.values()], updated: Date.now() };
}

/* ---------------- eşitleme ---------------- */
function setSync(state, title) { const s = $('syncState'); s.className = 'sync ' + (state || ''); s.title = title || ''; }
async function save() {
  S.dirty = true;
  S.data.updated = Date.now();
  const text = await sealObj(S.data);
  localStorage.setItem(CACHE_KEY, text);
  render();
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
        S.data = S.dirty ? merge(S.data, remote) : remote;
        S.remoteVersion = version;
        render();
      }
      if (S.dirty) {
        const text = await sealObj(S.data);
        const r = await updateFile(S.fileId, text);
        S.remoteVersion = r.version; localStorage.setItem(CACHE_KEY, text);
      }
    }
    S.dirty = false; setSync('', 'Eşitlendi ' + new Date().toLocaleTimeString('tr-TR'));
  } catch (e) {
    setSync('bad', 'Eşitlenemedi: ' + e.message);
    if (S.dirty) toast('Kaydedildi, Drive ile eşitlenemedi. İnternet gelince tekrar denenecek.');
  } finally {
    S.syncing = false;
    if (S.again) { S.again = false; syncNow(); }
  }
}

/* ---------------- kilit akışı ---------------- */
let pendingText = null;
function showLock(msg) {
  S.key = null; S.data = null; S.salt = null; pendingText = null;
  $('main').classList.add('hidden'); $('lock').classList.remove('hidden');
  closeSheet(); $('menu').classList.add('hidden');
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
    } else {
      $('btnConnect').classList.add('hidden'); $('createForm').classList.remove('hidden');
      $('lockMsg').textContent = 'Bağlandı.';
    }
  } catch (e) { $('lockErr').textContent = e.message; $('lockMsg').textContent = 'Google hesabınla bağlan.'; }
};
$('unlockForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const pw = $('masterPw').value; $('lockErr').textContent = ''; $('lockMsg').textContent = 'Açılıyor…';
  const tokP = tokenValid() ? Promise.resolve() : getToken(true).catch(() => {}); // dokunuş anında Google oturumunu başlat
  try {
    const r = await openBlob(pendingText, pw);
    S.key = r.key; S.salt = r.salt; S.data = r.data; $('masterPw').value = '';
    enterMain();
    // Google oturumu gelince Drive'dan güncel hali al
    tokP.then(() => refreshFromDrive());
  } catch (e) { $('lockErr').textContent = e.message; $('lockMsg').textContent = 'Ana şifreni gir.'; }
};
$('createForm').onsubmit = async (ev) => {
  ev.preventDefault();
  const a = $('newPw1').value, b = $('newPw2').value;
  if (a.length < 12) return ($('lockErr').textContent = 'Ana şifre en az 12 karakter olmalı.');
  if (a !== b) return ($('lockErr').textContent = 'Şifreler aynı değil.');
  S.salt = crypto.getRandomValues(new Uint8Array(16));
  S.key = await deriveKey(a, S.salt, CFG.iter);
  $('newPw1').value = $('newPw2').value = '';
  S.data = { entries: [], updated: Date.now() };
  S.dirty = true; enterMain(); await syncNow();
  toast('Kasa oluşturuldu. Menüden CSV içe aktarabilirsin.');
};
async function refreshFromDrive() {
  try {
    if (!S.key) return;
    if (!S.fileId) { const f = await findFile(); if (!f) return; S.fileId = f.id; localStorage.setItem(FILEID_KEY, f.id); }
    const { text, version } = await downloadFile(S.fileId);
    const remote = await openWithKey(text);
    S.data = S.dirty ? merge(S.data, remote) : remote;
    S.remoteVersion = version; localStorage.setItem(CACHE_KEY, text);
    render(); setSync('', 'Eşitlendi ' + new Date().toLocaleTimeString('tr-TR'));
    if (S.dirty) syncNow();
  } catch (e) { setSync('bad', 'Çevrimdışı / eşitlenemedi: ' + e.message); }
}
function enterMain() {
  $('lock').classList.add('hidden'); $('main').classList.remove('hidden');
  S.lastAct = Date.now(); render();
}
$('btnLock').onclick = () => showLock();

/* otomatik kilit */
['click', 'keydown', 'touchstart', 'scroll'].forEach((ev) => document.addEventListener(ev, () => (S.lastAct = Date.now()), { passive: true }));
setInterval(() => { if (S.key && Date.now() - S.lastAct > CFG.autoLockMs) showLock('Hareketsizlik nedeniyle kilitlendi.'); }, 5000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) S.hiddenAt = Date.now();
  else if (S.key && S.hiddenAt && Date.now() - S.hiddenAt > CFG.autoLockMs) showLock('Kilitlendi.');
  else if (S.key) refreshFromDrive();
});

/* ---------------- liste ---------------- */
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const live = () => (S.data ? S.data.entries.filter((e) => !e.deleted) : []);
const norm = (s) => String(s || '').toLocaleLowerCase('tr-TR');
function render() {
  if (!S.data) return;
  const all = live();
  const groups = {};
  all.forEach((e) => (groups[e.group || 'Genel'] = (groups[e.group || 'Genel'] || 0) + 1));
  const names = Object.keys(groups).sort((a, b) => a.localeCompare(b, 'tr'));
  $('groups').innerHTML = `<button class="chip ${S.group === '*' ? 'on' : ''}" data-g="*">Tümü<small>${all.length}</small></button>` +
    names.map((g) => `<button class="chip ${S.group === g ? 'on' : ''}" data-g="${esc(g)}">${esc(g)}<small>${groups[g]}</small></button>`).join('');
  const q = norm(S.query);
  let list = all.filter((e) => (S.group === '*' || (e.group || 'Genel') === S.group));
  if (q) list = list.filter((e) => [e.title, e.user, e.notes, e.url, e.group, e.account].some((v) => norm(v).includes(q)));
  list.sort((a, b) => (a.group || '').localeCompare(b.group || '', 'tr') || (a.title || '').localeCompare(b.title || '', 'tr'));
  if (!list.length) { $('list').innerHTML = `<div class="empty">${all.length ? 'Sonuç yok.' : 'Henüz kayıt yok. ＋ ile ekle ya da menüden CSV içe aktar.'}</div>`; return; }
  let html = '', last = null;
  for (const e of list) {
    const g = e.group || 'Genel';
    if (S.group === '*' && g !== last) { html += `<div class="gtitle">${esc(g)}</div>`; last = g; }
    const bd = e.importance === 'KRİTİK' ? '<span class="badge k">KRİTİK</span>' : e.importance === 'YÜKSEK' ? '<span class="badge y">YÜKSEK</span>' : '';
    html += `<div class="item" data-id="${e.id}">
      <div class="av">${esc((e.title || '?').trim().charAt(0).toLocaleUpperCase('tr-TR'))}</div>
      <div class="tx"><div class="t">${esc(e.title)}${bd}</div><div class="u">${esc(e.user || e.account || '')}</div></div>
      ${e.user ? `<button class="qc" data-c="user" data-id="${e.id}">Kullanıcı</button>` : ''}
      ${e.pass ? `<button class="qc" data-c="pass" data-id="${e.id}">Şifre</button>` : ''}
    </div>`;
  }
  $('list').innerHTML = html;
}
$('groups').onclick = (ev) => { const b = ev.target.closest('.chip'); if (!b) return; S.group = b.dataset.g; render(); };
$('search').oninput = (ev) => { S.query = ev.target.value; render(); };
$('list').onclick = (ev) => {
  const q = ev.target.closest('.qc');
  if (q) { ev.stopPropagation(); const e = byId(q.dataset.id); copy(e[q.dataset.c], q.dataset.c === 'pass' ? 'Şifre' : 'Kullanıcı adı'); return; }
  const it = ev.target.closest('.item'); if (it) showDetail(it.dataset.id);
};
const byId = (id) => S.data.entries.find((e) => e.id === id);

/* ---------------- kopyalama ---------------- */
let clipTimer = null;
async function copy(text, label) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    toast(`${label} kopyalandı`);
    clearTimeout(clipTimer);
    clipTimer = setTimeout(() => { if (document.hasFocus()) navigator.clipboard.writeText('').catch(() => {}); }, CFG.clipClearMs);
  } catch {
    const ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); toast(`${label} kopyalandı`);
  }
}
let toastT = null;
function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.remove('hidden'); clearTimeout(toastT); toastT = setTimeout(() => t.classList.add('hidden'), 2200); }

/* ---------------- detay ---------------- */
const FIELDS = [
  ['user', 'Kullanıcı adı', false], ['pass', 'Şifre', true], ['pin', 'PIN / PUK', true], ['secret', 'Güvenlik sözcüğü', true],
  ['account', 'Müşteri / hesap no', false], ['url', 'Link / IP', false], ['notes', 'Not', false],
];
function showDetail(id) {
  const e = byId(id); if (!e) return;
  const rows = FIELDS.filter(([k]) => e[k]).map(([k, lbl, secret]) => {
    const isUrl = k === 'url' && /^https?:\/\//i.test(e[k]);
    return `<div class="field"><div class="grow"><div class="lbl">${lbl}</div>
      <div class="val ${secret || k === 'user' ? 'mono' : ''}" data-k="${k}" data-s="${secret ? 1 : 0}">${secret ? '••••••••' : esc(e[k])}</div></div>
      <div class="acts">${secret ? `<button class="mini" data-show="${k}">Göster</button>` : ''}
      ${isUrl ? `<button class="mini" data-open="${k}">Aç</button>` : ''}
      ${k !== 'notes' ? `<button class="mini" data-copy="${k}">Kopyala</button>` : ''}</div></div>`;
  }).join('');
  const bd = e.importance && e.importance !== 'NORMAL' ? `<span class="badge ${e.importance === 'KRİTİK' ? 'k' : 'y'}">${esc(e.importance)}</span>` : '';
  openSheet(`<h2>${esc(e.title)}${bd}</h2><div class="sub">${esc(e.group || 'Genel')}${e.updated ? ' · ' + new Date(e.updated).toLocaleDateString('tr-TR') : ''}</div>
    ${rows || '<p class="muted">Bilgi yok.</p>'}
    <div class="row"><button class="btn" id="dEdit">Düzenle</button><button class="btn primary" id="dClose">Kapat</button></div>`);
  const card = $('sheetCard');
  card.onclick = (ev) => {
    const t = ev.target;
    if (t.dataset.copy) copy(e[t.dataset.copy], FIELDS.find((f) => f[0] === t.dataset.copy)[1]);
    if (t.dataset.show) { const v = card.querySelector(`.val[data-k="${t.dataset.show}"]`); const hid = v.textContent.startsWith('•'); v.textContent = hid ? e[t.dataset.show] : '••••••••'; t.textContent = hid ? 'Gizle' : 'Göster'; }
    if (t.dataset.open) window.open(e[t.dataset.open], '_blank', 'noopener');
    if (t.id === 'dClose') closeSheet();
    if (t.id === 'dEdit') showEdit(e.id);
  };
}

/* ---------------- ekle / düzenle ---------------- */
function genPw(n = 20) {
  const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%*-_+=?';
  const r = crypto.getRandomValues(new Uint32Array(n)); let s = '';
  for (let i = 0; i < n; i++) s += a[r[i] % a.length];
  return s;
}
function showEdit(id) {
  const e = id ? { ...byId(id) } : { group: S.group !== '*' ? S.group : '', importance: 'NORMAL' };
  const groups = [...new Set(live().map((x) => x.group || 'Genel'))].sort((a, b) => a.localeCompare(b, 'tr'));
  const inp = (k, lbl, type = 'text', extra = '') => `<label>${lbl}</label><input id="f_${k}" type="${type}" value="${esc(e[k] || '')}" autocomplete="off" autocapitalize="off" spellcheck="false" ${extra}>`;
  openSheet(`<h2>${id ? 'Düzenle' : 'Yeni kayıt'}</h2><div class="form">
    ${inp('title', 'Hizmet / sistem adı', 'text', 'required')}
    <label>Klasör</label><input id="f_group" list="glist" value="${esc(e.group || '')}" placeholder="Örn. BANKA" autocomplete="off"><datalist id="glist">${groups.map((g) => `<option value="${esc(g)}">`).join('')}</datalist>
    ${inp('user', 'Kullanıcı adı')}
    <label>Şifre</label><div class="pwrow"><input id="f_pass" type="text" value="${esc(e.pass || '')}" autocomplete="off" autocapitalize="off" spellcheck="false"><button class="mini" id="fGen" type="button">Üret</button></div>
    <div class="warn" id="pwWarn"></div>
    ${inp('pin', 'PIN / PUK')}
    ${inp('secret', 'Güvenlik sözcüğü')}
    ${inp('account', 'Müşteri / hesap no')}
    ${inp('url', 'Link / IP')}
    <label>Önem</label><select id="f_importance">${['NORMAL', 'YÜKSEK', 'KRİTİK'].map((o) => `<option ${e.importance === o ? 'selected' : ''}>${o}</option>`).join('')}</select>
    <label>Not</label><textarea id="f_notes">${esc(e.notes || '')}</textarea>
    <div class="row"><button class="btn" id="fCancel" type="button">Vazgeç</button><button class="btn primary" id="fSave" type="button">Kaydet</button></div>
    ${id ? '<button class="btn danger wide" id="fDel" type="button">Sil</button><div id="delBox"></div>' : ''}
  </div>`);
  const warn = () => {
    const p = $('f_pass').value; const w = [];
    if (p && p.length < 10) w.push('kısa');
    if (p && live().some((x) => x.pass === p && x.id !== id)) w.push('başka hesapta da kullanılıyor');
    $('pwWarn').textContent = w.length ? 'Uyarı: şifre ' + w.join(', ') + '.' : '';
  };
  $('f_pass').oninput = warn; warn();
  $('fGen').onclick = () => { $('f_pass').value = genPw(); warn(); };
  $('fCancel').onclick = () => (id ? showDetail(id) : closeSheet());
  $('fSave').onclick = async () => {
    const v = (k) => $('f_' + k).value.trim();
    if (!v('title')) { $('f_title').focus(); return toast('Hizmet adı gerekli'); }
    const rec = { id: id || crypto.randomUUID(), title: v('title'), group: v('group') || 'Genel', user: v('user'), pass: $('f_pass').value,
      pin: v('pin'), secret: v('secret'), account: v('account'), url: v('url'), importance: v('importance'), notes: $('f_notes').value.trim(), updated: Date.now() };
    const i = S.data.entries.findIndex((x) => x.id === rec.id);
    if (i >= 0) S.data.entries[i] = rec; else S.data.entries.push(rec);
    await save(); toast('Kaydedildi'); showDetail(rec.id);
  };
  if (id) $('fDel').onclick = () => {
    $('delBox').innerHTML = `<div class="confirm-box">"${esc(e.title)}" silinsin mi? Bu işlem geri alınamaz.<div class="row"><button class="btn" id="dNo">Hayır</button><button class="btn danger" id="dYes">Evet, sil</button></div></div>`;
    $('dNo').onclick = () => ($('delBox').innerHTML = '');
    $('dYes').onclick = async () => {
      const x = byId(id); Object.assign(x, { deleted: true, updated: Date.now(), pass: '', pin: '', secret: '', notes: '', user: '' });
      await save(); closeSheet(); toast('Silindi');
    };
  };
}
$('btnAdd').onclick = () => showEdit(null);

/* ---------------- sheet ---------------- */
function openSheet(html) { $('sheetCard').innerHTML = html; $('sheetCard').onclick = null; $('sheet').classList.remove('hidden'); }
function closeSheet() { $('sheet').classList.add('hidden'); $('sheetCard').innerHTML = ''; }
$('sheet').onclick = (ev) => { if (ev.target.id === 'sheet') closeSheet(); };
document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape') { closeSheet(); $('menu').classList.add('hidden'); } });

/* ---------------- menü ---------------- */
$('btnMenu').onclick = () => { $('mInfo').textContent = `${live().length} kayıt · ${$('syncState').title}`; $('menu').classList.remove('hidden'); };
$('mClose').onclick = () => $('menu').classList.add('hidden');
$('menu').onclick = (ev) => { if (ev.target.id === 'menu') $('menu').classList.add('hidden'); };
async function userSync() {
  try { await getToken(true); } catch (e) { return toast(e.message); }
  await refreshFromDrive(); if (S.dirty) await syncNow();
  toast($('syncState').classList.contains('bad') ? 'Eşitlenemedi' : 'Eşitlendi');
}
$('mSync').onclick = () => { $('menu').classList.add('hidden'); userSync(); };
$('syncState').onclick = () => userSync();
$('mImport').onchange = async (ev) => {
  const file = ev.target.files[0]; ev.target.value = ''; if (!file) return;
  try {
    const rows = parseCSV(await file.text());
    const head = rows.shift().map((h) => norm(h).trim());
    const col = (names) => head.findIndex((h) => names.includes(h));
    const ix = { group: col(['grup', 'group']), title: col(['baslik', 'başlık', 'title', 'hizmet']), user: col(['kullanici', 'kullanıcı', 'username', 'user']),
      pass: col(['sifre', 'şifre', 'password']), pin: col(['pin']), secret: col(['guvenliksozcugu', 'güvenlik sözcüğü', 'secret']),
      account: col(['hesapno', 'account']), url: col(['link', 'url']), notes: col(['not', 'notes']), importance: col(['onem', 'önem', 'importance']) };
    if (ix.title < 0) throw new Error('CSV başlıkları tanınmadı');
    let n = 0;
    for (const r of rows) {
      const g = (k) => (ix[k] >= 0 ? (r[ix[k]] || '').trim() : '');
      if (!g('title')) continue;
      S.data.entries.push({ id: crypto.randomUUID(), title: g('title'), group: g('group') || 'Genel', user: g('user'), pass: ix.pass >= 0 ? r[ix.pass] || '' : '',
        pin: g('pin'), secret: g('secret'), account: g('account'), url: g('url'), notes: g('notes'), importance: g('importance') || 'NORMAL', updated: Date.now() });
      n++;
    }
    $('menu').classList.add('hidden'); await save(); toast(`${n} kayıt içe aktarıldı. CSV dosyasını şimdi silebilirsin.`);
  } catch (e) { toast('İçe aktarılamadı: ' + e.message); }
};
$('mChangePw').onclick = () => {
  $('menu').classList.add('hidden');
  openSheet(`<h2>Ana şifreyi değiştir</h2><div class="form">
    <label>Mevcut ana şifre</label><input id="c0" type="password" autocomplete="current-password">
    <label>Yeni ana şifre (en az 12 karakter)</label><input id="c1" type="password" autocomplete="new-password">
    <label>Yeni ana şifre tekrar</label><input id="c2" type="password" autocomplete="new-password">
    <p class="err" id="cErr"></p>
    <div class="row"><button class="btn" id="cNo">Vazgeç</button><button class="btn primary" id="cYes">Değiştir</button></div></div>`);
  $('cNo').onclick = closeSheet;
  $('cYes').onclick = async () => {
    try {
      const test = await deriveKey($('c0').value, S.salt, CFG.iter);
      const probe = await sealWith(test);
      if (!probe) throw new Error();
    } catch { return ($('cErr').textContent = 'Mevcut ana şifre yanlış.'); }
    const a = $('c1').value, b = $('c2').value;
    if (a.length < 12) return ($('cErr').textContent = 'En az 12 karakter.');
    if (a !== b) return ($('cErr').textContent = 'Şifreler aynı değil.');
    S.salt = crypto.getRandomValues(new Uint8Array(16)); S.key = await deriveKey(a, S.salt, CFG.iter);
    await save(); closeSheet(); toast('Ana şifre değiştirildi. Diğer cihazda yeni şifreyle gir.');
  };
};
async function sealWith(key) {
  // mevcut önbellek dosyasını verilen anahtarla açmayı dener (şifre doğrulama)
  const f = JSON.parse(localStorage.getItem(CACHE_KEY));
  if (f.salt !== b64(S.salt)) return false;
  await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, key, unb64(f.ct));
  return true;
}

/* ---------------- CSV ---------------- */
function parseCSV(text) {
  text = text.replace(/^﻿/, '');
  const rows = []; let row = [], f = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"') q = true;
    else if (c === ',') { row.push(f); f = ''; }
    else if (c === '\n') { row.push(f); rows.push(row); row = []; f = ''; }
    else if (c !== '\r') f += c;
  }
  if (f || row.length) { row.push(f); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim()));
}

/* ---------------- başlangıç ---------------- */
if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
showLock();
