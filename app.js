// Korlátkövető – Kincsem K7 „A” épület erkélykorlátjai.
// Minden adat titkosítva van a nyilvános tárhelyen; a jelszó egy „borítékot” nyit, abban vannak a kulcsok.
// Az állapotok a GitHub tárház „adat” ágán, a status.enc fájlban (minden jelölés egy commit).
import * as THREE from 'three';
import { OrbitControls } from './vendor/OrbitControls.js';
import { mergeGeometries } from './vendor/BufferGeometryUtils.js';

// ---------------------------------------------------------------------------------------------------------------
// állapotfokozatok
const FOK = [
  { k: 0, nev: 'Nincs elkezdve', szin: '#6f7c86' },
  { k: 1, nev: 'Legyártva', szin: '#a9bfd3' },
  { k: 2, nev: 'Horganyozva', szin: '#6f97c4' },
  { k: 3, nev: 'Porszórva', szin: '#3a64a6' },
  { k: 4, nev: 'Helyszínen', szin: '#f0b429' },
  { k: 5, nev: 'Részben felszerelve', rovid: 'végdarab nélkül', szin: '#e8731a' },
  { k: 6, nev: 'Felszerelve', szin: '#2f9e55' },
  { k: 7, nev: 'Átadva', szin: '#0f5530' },
];
const SZEREP = {
  admin: { nev: 'Admin', allithat: [0, 1, 2, 3, 4, 5, 6, 7] },
  szerelo: { nev: 'Szerelő', allithat: [4, 5, 6] },
  megrendelo: { nev: 'Megtekintő', allithat: [] },
};
const OLDAL = { Ny: 'nyugati oldal', U: 'udvari oldal', 'É': 'északi oldal', 'ÉU': 'északi tömb udvara', D: 'déli vég' };
const MEGRENDELO_ELREJT = 4;          // a megrendelő a gyártási fokozatokat (1–3) „gyártás alatt”-ként látja

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const fmt = (x, d = 0) => Number(x).toLocaleString('hu-HU', { minimumFractionDigits: d, maximumFractionDigits: d });
const ido = (iso) => iso ? new Date(iso).toLocaleString('hu-HU', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }) : '';

// ---------------------------------------------------------------------------------------------------------------
// titkosítás (WebCrypto, AES-256-GCM)
const b64d = (s) => Uint8Array.from(atob(s.replace(/\s/g, '')), (c) => c.charCodeAt(0));
function b64e(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
const kulcs = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function nyit(rawKey, buf) {
  const u = new Uint8Array(buf);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.subarray(0, 12) }, await kulcs(rawKey), u.subarray(12)));
}
async function zar(rawKey, u8) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await kulcs(rawKey), u8));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return out;
}
async function boritekNyitas(jelszo) {
  const keys = await (await fetch('data/keys.json', { cache: 'no-store' })).json();
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(jelszo), 'PBKDF2', false, ['deriveKey']);
  const k = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64d(keys.salt), iterations: keys.iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  for (const b of keys.boritekok) {
    try {
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(b.iv) }, k, b64d(b.ct));
      return { ...JSON.parse(new TextDecoder().decode(pt)), kiadas: keys.kiadas || '' };
    } catch { /* másik boríték */ }
  }
  return null;
}
const tolt = async (fajl) => {
  const r = await fetch('data/' + fajl, { cache: 'no-cache' });
  if (!r.ok) throw new Error(`${fajl}: ${r.status}`);
  return r.arrayBuffer();
};

// ---------------------------------------------------------------------------------------------------------------
// állapottár: GitHub (élő) vagy a böngésző (helyi próba: ?helyi)
const URES = () => ({ v: 1, frissitve: null, allapot: {}, naplo: [] });
class GitHubTar {
  constructor(b) { this.b = b; this.sha = null; this.adatk = b64d(b.adatkulcs); this.ut = `https://api.github.com/repos/${b.repo.owner}/${b.repo.name}/contents/status.enc`; }
  fejlec() {
    const h = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
    if (this.b.token) h.Authorization = `Bearer ${this.b.token}`;
    return h;
  }
  async olvas() {
    const r = await fetch(`${this.ut}?ref=${this.b.repo.adat_ag}&t=${Date.now()}`, { headers: this.fejlec(), cache: 'no-store' });
    if (r.status === 404) { this.sha = null; return URES(); }
    if (!r.ok) {
      if (!this.b.token) {           // megtekintő: ha az API-korlát elfogyott, a nyers fájl is jó
        const n = await fetch(`https://raw.githubusercontent.com/${this.b.repo.owner}/${this.b.repo.name}/${this.b.repo.adat_ag}/status.enc`, { cache: 'no-store' });
        if (n.ok) return JSON.parse(new TextDecoder().decode(await nyit(this.adatk, b64d(await n.text()))));
      }
      throw new Error(`Az állapot nem tölthető le (${r.status}).`);
    }
    const j = await r.json();
    this.sha = j.sha;
    // a fájl maga is base64 szöveg (a GitHub fájl-API a bináris tartalmat elrontja)
    const szoveg = new TextDecoder().decode(b64d(j.content));
    return JSON.parse(new TextDecoder().decode(await nyit(this.adatk, b64d(szoveg))));
  }
  async ir(valtoztat) {
    if (!this.b.token) throw new Error(this.b.szerep === 'megrendelo' ? 'Ezzel a jelszóval csak megtekinteni lehet.'
      : 'A mentés még nincs bekapcsolva az oldalon (hiányzik a GitHub-kulcs). Szólj Csabának.');
    for (let probal = 0; probal < 6; probal++) {
      const st = await this.olvas();
      valtoztat(st);
      const szoveg = b64e(await zar(this.adatk, new TextEncoder().encode(JSON.stringify(st))));
      const tartalom = b64e(new TextEncoder().encode(szoveg));
      const body = { message: 'frissítés', content: tartalom, branch: this.b.repo.adat_ag };
      if (this.sha) body.sha = this.sha;
      const r = await fetch(this.ut, { method: 'PUT', headers: { ...this.fejlec(), 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      if (r.ok) { this.sha = (await r.json()).content.sha; return st; }
      if (r.status === 409 || r.status === 422) { await new Promise((ok) => setTimeout(ok, 400 + Math.random() * 900)); continue; }
      throw new Error(`Mentési hiba (${r.status}).`);
    }
    throw new Error('Többen mentettek egyszerre – próbáld újra.');
  }
}
class HelyiTar {
  constructor() { this.k = 'korlatkoveto-helyi-allapot'; }
  async olvas() { return JSON.parse(localStorage.getItem(this.k) || 'null') || URES(); }
  async ir(valtoztat) { const st = await this.olvas(); valtoztat(st); localStorage.setItem(this.k, JSON.stringify(st)); return st; }
}

// ---------------------------------------------------------------------------------------------------------------
const A = {
  b: null, szerep: null, model: null, admin: null, st: URES(), tar: null, nev: localStorage.getItem('korlatkoveto-nev') || '',
  korlat: new Map(), kijelolt: new Set(), kijeloloMod: false, nezet: localStorage.getItem('korlatkoveto-nezet') || 'haromd',
  em2d: 1, em3d: 0, aktiv: null, plan: {},
};
const fokOf = (id) => (A.st.allapot[id]?.f ?? 0);
const elemKulcs = (id, i) => `${id}#${i}`;
const elemFok = (id, i) => (A.st.elem?.[elemKulcs(id, i)]?.f ?? fokOf(id));
const ELEMTIP = { S: 'Sarokelem', P: '3,00 m panel', V: 'Végdarab' };
const lathatoFok = (f) => (A.szerep === 'megrendelo' && f > 0 && f < MEGRENDELO_ELREJT ? 0 : f);
const fokNev = (f) => (A.szerep === 'megrendelo' && f < MEGRENDELO_ELREJT ? 'Gyártás / előkészítés alatt' : FOK[f].nev);
const fokSzin = (f) => FOK[lathatoFok(f)].szin;
const tipus = (k) => A.model.tipusok[k.tipus];
const mezo = (k) => k.id.split('-')[2] || '';
const nev = (k) => `LK_${k.tipus}${mezo(k) ? ' ' + mezo(k) : ''}`;
const cim = (k) => k.em ? `${nev(k)} · ${k.em}. emelet` : `LK_${k.tipus} – tartalék`;

function uzen(sz, hiba = false, mp = 2600) {
  const u = $('#uzenet'); u.textContent = sz; u.classList.toggle('hiba', hiba); u.hidden = false;
  clearTimeout(uzen.t); uzen.t = setTimeout(() => (u.hidden = true), mp);
}

// ---------------------------------------------------------------------------------------------------------------
// belépés
async function belepes(boritek, emlekezz) {
  A.b = boritek; A.szerep = boritek.szerep;
  const adatk = b64d(boritek.adatkulcs);
  A.model = JSON.parse(new TextDecoder().decode(await nyit(adatk, await tolt('model.enc'))));
  if (boritek.adminkulcs) A.admin = JSON.parse(new TextDecoder().decode(await nyit(b64d(boritek.adminkulcs), await tolt('admin.enc'))));
  for (const k of [...A.model.korlatok, ...A.model.tartalek]) A.korlat.set(k.id, k);
  const helyi = new URLSearchParams(location.search).has('helyi');
  A.tar = helyi ? new HelyiTar() : new GitHubTar(boritek);
  window.korlatDebug = { A, H };   // hibakereséshez (a belépett felhasználó amúgy is látja ezeket az adatokat)
  if (emlekezz) localStorage.setItem('korlatkoveto-boritek', JSON.stringify(boritek));
  $('#belepes').hidden = true; $('#app').hidden = false;
  document.title = A.model.projekt.rovid;
  $('#cim').textContent = A.model.projekt.nev;
  $('#menuKi').textContent = `${SZEREP[A.szerep].nev}${A.nev ? ' · ' + A.nev : ''}${helyi ? ' · HELYI PRÓBA' : ''}`;
  $$('[data-csak]').forEach((el) => (el.hidden = !el.dataset.csak.split(' ').includes(A.szerep)));
  epitSzurok(); epitEmeletValasztok(); jelmagyarazat(); kpi();
  await frissit(true);
  valt(A.szerep === 'megrendelo' && A.nezet === 'naplo' ? 'haromd' : A.nezet);
  setInterval(() => { if (document.visibilityState === 'visible') frissit(); }, 60000);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') frissit(); });
}
$('#belepForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const g = $('#belepGomb'); g.disabled = true; g.textContent = 'Ellenőrzés…'; $('#belepHiba').textContent = '';
  try {
    const b = await boritekNyitas($('#jelszo').value);
    if (!b) { $('#belepHiba').textContent = 'Hibás jelszó.'; return; }
    await belepes(b, $('#emlekezz').checked);
  } catch (err) {
    $('#belepHiba').textContent = 'Nem sikerült betölteni: ' + err.message;
  } finally { g.disabled = false; g.textContent = 'Belépés'; }
});
(async () => {
  const m = localStorage.getItem('korlatkoveto-boritek');
  if (m) {
    try {
      const b = JSON.parse(m), keys = await (await fetch('data/keys.json', { cache: 'no-store' })).json();
      if ((keys.kiadas || '') === (b.kiadas || '')) { await belepes(b, true); return; }
      localStorage.removeItem('korlatkoveto-boritek');
      $('#belepHiba').textContent = 'Az oldal frissült – kérlek, lépj be újra a jelszóval.';
    } catch { localStorage.removeItem('korlatkoveto-boritek'); }
  }
  $('#belepes').hidden = false; $('#jelszo').focus();
})();

// ---------------------------------------------------------------------------------------------------------------
// frissítés, mentés
async function frissit(elso = false) {
  try {
    const st = await A.tar.olvas();
    const valt_ = JSON.stringify(st.allapot) !== JSON.stringify(A.st.allapot) || elso;
    A.st = st;
    if (valt_) mindetRajzol();
  } catch (err) { uzen(err.message, true, 5000); }
}
async function kerNev() {
  if (A.nev) return A.nev;
  const d = $('#nevDialog'); $('#nevMezo').value = '';
  d.showModal();
  await new Promise((ok) => d.addEventListener('close', ok, { once: true }));
  A.nev = $('#nevMezo').value.trim() || 'ismeretlen';
  localStorage.setItem('korlatkoveto-nev', A.nev);
  $('#menuKi').textContent = `${SZEREP[A.szerep].nev} · ${A.nev}`;
  return A.nev;
}
async function beallit(ids, f) {
  ids = ids.filter((id) => fokOf(id) !== f || (A.korlat.get(id).elemek || []).some((_, i) => elemFok(id, i) !== f));
  if (!ids.length) return;
  if (!SZEREP[A.szerep].allithat.includes(f)) return uzen('Ezt a fokozatot ezzel a jelszóval nem lehet beállítani.', true);
  const nev = await kerNev();
  const most = new Date().toISOString();
  const valtoztat = (st) => {
    const elozo = {};
    for (const id of ids) {
      elozo[id] = st.allapot[id]?.f ?? 0; st.allapot[id] = { f, at: most, by: nev };
      if (st.elem) for (const kk of Object.keys(st.elem)) if (kk.startsWith(id + '#')) delete st.elem[kk];
    }
    st.naplo.push({ t: most, by: nev, f, ids, elozo });
    if (st.naplo.length > 3000) st.naplo.splice(0, st.naplo.length - 3000);
    st.frissitve = most;
  };
  const regi = JSON.parse(JSON.stringify(A.st));
  valtoztat(A.st); mindetRajzol();                 // azonnal látszik, a mentés a háttérben fut
  uzen('Mentés…', false, 20000);
  try {
    A.st = await A.tar.ir(valtoztat); mindetRajzol();
    uzen(ids.length === 1 ? `Mentve: ${FOK[f].nev}` : `Mentve: ${ids.length} korlát → ${FOK[f].nev}`);
  } catch (err) {
    A.st = regi; mindetRajzol(); uzen(err.message, true, 6000);
  }
}

async function beallitElem(id, i, f) {
  if (!SZEREP[A.szerep].allithat.includes(f)) return uzen('Ezt a fokozatot ezzel a jelszóval nem lehet beállítani.', true);
  const nev = await kerNev(), most = new Date().toISOString(), kk = elemKulcs(id, i);
  const e = A.korlat.get(id).elemek[i];
  const valtoztat = (st) => {
    st.elem ||= {};
    const elozo = st.elem[kk]?.f ?? (st.allapot[id]?.f ?? 0);
    st.elem[kk] = { f, at: most, by: nev };
    st.naplo.push({ t: most, by: nev, f, ids: [id], elem: `${e.nev}${e.tip === 'P' ? ' ' + e.kod : ''}`, elozo: { [kk]: elozo } });
    st.frissitve = most;
  };
  const regi = JSON.parse(JSON.stringify(A.st));
  valtoztat(A.st); mindetRajzol(); uzen('Mentés…', false, 20000);
  try { A.st = await A.tar.ir(valtoztat); mindetRajzol(); uzen(`Mentve: ${e.nev} → ${FOK[f].nev}`); }
  catch (err) { A.st = regi; mindetRajzol(); uzen(err.message, true, 6000); }
}

// ---------------------------------------------------------------------------------------------------------------
// számítások
function osszeg(szuro = () => true) {
  const o = { db: 0, kg: 0, fm: 0, m2: 0 };
  for (const k of A.korlat.values()) {
    if (!szuro(k)) continue;
    const t = tipus(k); o.db++; o.kg += t.kg; o.fm += t.hossz; o.m2 += t.m2;
  }
  return o;
}
function kpi() {
  const kesz = osszeg((k) => fokOf(k.id) >= 6), resz = osszeg((k) => fokOf(k.id) === 5), O = A.model.osszes;
  $('#kpi').innerHTML = `Felszerelve <b>${kesz.db} / ${O.db} db</b> · <b>${fmt(kesz.kg)} kg</b> (${fmt(kesz.kg / O.kg * 100, 1)} %)`
    + (resz.db ? ` · részben ${resz.db}` : '');
}
function mindetRajzol() {
  kpi();
  if (H.kesz) H.szinez();
  rajzol2d(); rajzolLista(); rajzolOsszesito(); rajzolNaplo();
  if (A.aktiv) nyitKartya(A.aktiv, false);
  tomegesSav();
}

// ---------------------------------------------------------------------------------------------------------------
// nézetváltás, menü
function valt(n) {
  A.nezet = n; localStorage.setItem('korlatkoveto-nezet', n);
  $$('.fulek button').forEach((b) => b.setAttribute('aria-current', b.dataset.nezet === n ? 'page' : 'false'));
  $$('.nezet').forEach((s) => (s.hidden = s.id !== 'v-' + n));
  if (n === 'haromd') H.indit();
  if (n === 'alaprajz') rajzol2d();
}
$$('.fulek button').forEach((b) => b.addEventListener('click', () => valt(b.dataset.nezet)));
$('#menuGomb').addEventListener('click', () => { const m = $('#menu'); m.hidden = !m.hidden; $('#menuGomb').setAttribute('aria-expanded', String(!m.hidden)); });
$('#menu').addEventListener('click', async (e) => {
  const a = e.target.dataset.akcio; if (!a) return;
  $('#menu').hidden = true;
  if (a === 'kilep') { localStorage.removeItem('korlatkoveto-boritek'); location.reload(); }
  if (a === 'frissit') { await frissit(true); uzen('Frissítve.'); }
  if (a === 'nev') { A.nev = ''; await kerNev(); }
});

function epitEmeletValasztok() {
  const v3 = $('#emeletValaszto3d'), v2 = $('#emeletValaszto2d');
  v3.innerHTML = '<button data-em="0" aria-pressed="true">Mind</button>' + [1, 2, 3, 4, 5, 6, 7].map((e) => `<button data-em="${e}" aria-pressed="false">${e}.</button>`).join('');
  v2.innerHTML = [1, 2, 3, 4, 5, 6, 7].map((e) => `<button data-em="${e}" aria-pressed="${e === 1}" aria-label="${e}. emelet">${e}.</button>`).join('');
  v3.addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; A.em3d = +b.dataset.em; $$('button', v3).forEach((x) => x.setAttribute('aria-pressed', String(x === b))); H.emelet(A.em3d); });
  v2.addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; A.em2d = +b.dataset.em; $$('button', v2).forEach((x) => x.setAttribute('aria-pressed', String(x === b))); rajzol2d(true); });
}
function jelmagyarazat() {
  const lat = A.szerep === 'megrendelo' ? [{ nev: 'Gyártás / előkészítés alatt', szin: FOK[0].szin }, ...FOK.slice(MEGRENDELO_ELREJT)] : FOK;
  $('#jelmagyarazat').innerHTML = lat.map((f) => `<span><i class="fok" style="background:${f.szin}"></i>${f.nev}</span>`).join('');
}

// ---------------------------------------------------------------------------------------------------------------
// kártya (egy korlát)
function nyitKartya(id, fokusz = true) {
  const k = A.korlat.get(id); if (!k) return;
  A.aktiv = id;
  const t = tipus(k), f = fokOf(id), a = A.st.allapot[id];
  const lehet = SZEREP[A.szerep].allithat;
  const tort = A.st.naplo.filter((n) => n.ids.includes(id)).slice(-6).reverse();
  const lathato = A.szerep === 'megrendelo' ? [] : lehet;
  $('#kartyaTartalom').innerHTML = `
    <h2>${cim(k)}</h2>
    <p class="hely">${k.em ? k.em + '. emelet, ' : ''}${k.hely}${k.potolva ? ' · a rajzon nincs felirata' : ''}</p>
    <div class="adatok">
      <div><b>${fmt(t.hossz, 2)}</b><span>m kézléc</span></div>
      <div><b>${fmt(t.kg, 1)}</b><span>kg</span></div>
      <div><b>${t.oszlop}</b><span>oszlop</span></div>
      <div><b>${t.alak}</b><span>alak</span></div>
    </div>
    <p class="most"><i class="fok" style="background:${fokSzin(f)}"></i><b>${fokNev(f)}</b>${a && A.szerep !== 'megrendelo' ? ` · ${a.by}, ${ido(a.at)}` : ''}</p>
    ${lathato.length ? `<p class="resz-cim">Az egész korlát:</p><div class="fok-gombok">${lathato.map((x) => `<button data-fok="${x}" aria-pressed="${x === f}"><i class="fok" style="background:${FOK[x].szin}"></i>${FOK[x].nev}</button>`).join('')}</div>` : ''}
    ${(k.elemek || []).length ? `<p class="resz-cim">Elemenként – a korlát ${k.elemek.length} darabból áll${A.szerep !== 'megrendelo' ? ' (egy darab külön is állítható)' : ''}:</p>
    <ol class="elemek">${k.elemek.map((e, i) => { const ef = elemFok(id, i);
      return `<li><i class="fok" style="background:${fokSzin(ef)}"></i><span class="enev"><b>${e.tip === 'S' ? 'Sarokelem ' + e.kod : e.nev}</b>
        <small>${e.tip === 'S' ? `rövid szár + ${Math.round(e.be * 100)} cm behajló vég` : e.tip === 'V' ? `kb. ${fmt(e.hossz, 2)} m – helyszíni mérés után` : `${fmt(e.hossz, 2)} m`}</small></span>
        ${lathato.length ? `<select data-elem="${i}" aria-label="${e.nev} állapota">${lathato.map((x) => `<option value="${x}" ${x === ef ? 'selected' : ''}>${FOK[x].nev}</option>`).join('')}${lathato.includes(ef) ? '' : `<option value="" selected disabled>${fokNev(ef)}</option>`}</select>` : `<span class="halv">${fokNev(ef)}</span>`}</li>`; }).join('')}</ol>` : ''}
    ${A.szerep !== 'megrendelo' && tort.length ? `<ul class="tortenet">${tort.map((n) => `<li>${ido(n.t)} · ${n.by}: ${n.elem ? n.elem + ' → ' : ''}${FOK[n.f].nev}${n.ids.length > 1 ? ` (${n.ids.length} korláttal együtt)` : ''}</li>`).join('')}</ul>` : ''}`;
  $$('#kartyaTartalom [data-fok]').forEach((b) => b.addEventListener('click', () => beallit([id], +b.dataset.fok)));
  $$('#kartyaTartalom [data-elem]').forEach((sel) => sel.addEventListener('change', () => beallitElem(id, +sel.dataset.elem, +sel.value)));
  $('#kartya').hidden = false;
  if (fokusz) { H.kiemel(id); rajzol2d(); }
}
$('#kartyaZar').addEventListener('click', () => { $('#kartya').hidden = true; A.aktiv = null; H.kiemel(null); rajzol2d(); });
function kattKorlat(id) {
  if (A.kijeloloMod) {
    A.kijelolt.has(id) ? A.kijelolt.delete(id) : A.kijelolt.add(id);
    rajzol2d(); rajzolLista(); tomegesSav();
  } else nyitKartya(id);
}
function tomegesSav() {
  const n = A.kijelolt.size, sav = $('#tomeges');
  if (!n || A.szerep === 'megrendelo') { sav.hidden = true; return; }
  sav.hidden = false;
  const o = osszeg((k) => A.kijelolt.has(k.id));
  $('#tomegesSzoveg').textContent = `${n} korlát kijelölve · ${fmt(o.fm, 1)} m · ${fmt(o.kg)} kg – állapot:`;
  $('#tomegesGombok').innerHTML = SZEREP[A.szerep].allithat.map((x) => `<button data-fok="${x}"><i class="fok" style="background:${FOK[x].szin}"></i>${FOK[x].nev}</button>`).join('');
  $$('#tomegesGombok [data-fok]').forEach((b) => b.addEventListener('click', async () => {
    const ids = [...A.kijelolt]; await beallit(ids, +b.dataset.fok); A.kijelolt.clear(); mindetRajzol();
  }));
}
$('#tomegesMegse').addEventListener('click', () => { A.kijelolt.clear(); mindetRajzol(); });
$('#kijeloloMod').addEventListener('click', (e) => {
  A.kijeloloMod = !A.kijeloloMod; e.currentTarget.setAttribute('aria-pressed', String(A.kijeloloMod));
  if (!A.kijeloloMod) { A.kijelolt.clear(); mindetRajzol(); } else uzen('Koppints a korlátokra a kijelöléshez.');
});

// ---------------------------------------------------------------------------------------------------------------
// 3D nézet – épület (homlokzat ablakokkal, födémek, erkélyválaszfalak, attika), korlátok (kézléc, oszlopok, pálcasor),
// minden korlát mellett a sorszáma (pl. 3-07)
const KIFELE = { Ny: [-1, 0], U: [1, 0], 'É': [0, -1], 'ÉU': [0, 1], D: [0, 1] };   // kifelé mutató irány (x, y)
function vaszonTex(w, h, rajz, ismetel = true) {
  const c = document.createElement('canvas'); c.width = w; c.height = h; rajz(c.getContext('2d'), w, h);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8;
  if (ismetel) t.wrapS = t.wrapT = THREE.RepeatWrapping;
  return t;
}
function sotetit(hex, f) { const c = new THREE.Color(hex); c.multiplyScalar(f); return c; }
// egy doboz vagy sík elhelyezése egy szakasz mentén: helyi x = a szakasz iránya
function szakaszra(geo, x1, y1, x2, y2, z) {
  const m = new THREE.Matrix4().makeRotationY(-Math.atan2(y2 - y1, x2 - x1));
  m.setPosition(x1, z, y1);
  return geo.applyMatrix4(m);
}
const H = {
  kesz: false, csoportok: new Map(), cimkek: new Map(), emeletek: [], anyag: {},
  indit() {
    if (this.kesz) { this.meret(); return; }
    this.kesz = true;
    const doboz = $('#haromdVaszon');
    const r = this.r = new THREE.WebGLRenderer({ antialias: true, preserveDrawingBuffer: true });
    r.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    r.toneMapping = THREE.ACESFilmicToneMapping; r.toneMappingExposure = 1.05;
    r.shadowMap.enabled = true; r.shadowMap.type = THREE.PCFSoftShadowMap;
    doboz.appendChild(r.domElement);
    const sc = this.sc = new THREE.Scene();
    sc.background = vaszonTex(2, 256, (x, w, h) => { const g = x.createLinearGradient(0, 0, 0, h);
      g.addColorStop(0, '#7fa7cf'); g.addColorStop(0.55, '#c3d6e6'); g.addColorStop(1, '#eef2f3'); x.fillStyle = g; x.fillRect(0, 0, w, h); }, false);
    sc.fog = new THREE.Fog('#e3eaee', 260, 900);
    this.cam = new THREE.PerspectiveCamera(40, 1, 0.3, 3000);
    sc.add(new THREE.HemisphereLight('#dce9f5', '#8c8f84', 1.25));
    const M = A.model, ME = M.meta.emeletmag, tet = M.meta.szint1 + 7 * ME;
    const [E, W] = M.tomeg;                       // E: északi tömb, W: nyugati szárny (ugyanattól az északi vonaltól)
    const X = E.x1, YE = E.y1, XU = W.x1, YD = W.y1;
    this.kozep = new THREE.Vector3(X / 2, tet / 2, YD / 2);
    const nap = new THREE.DirectionalLight('#fff3df', 2.4);
    nap.position.set(this.kozep.x - 70, 120, this.kozep.z - 90); nap.target.position.copy(this.kozep);
    nap.castShadow = true; nap.shadow.mapSize.set(2048, 2048); nap.shadow.bias = -0.0004; nap.shadow.normalBias = 0.03;
    Object.assign(nap.shadow.camera, { left: -80, right: 80, top: 80, bottom: -80, near: 10, far: 400 });
    sc.add(nap, nap.target);

    // talaj: zöld környezet + burkolt sáv az épület körül
    const talaj = new THREE.Mesh(new THREE.PlaneGeometry(900, 900), new THREE.MeshLambertMaterial({ color: '#a7b29a' }));
    talaj.rotation.x = -Math.PI / 2; talaj.position.set(this.kozep.x, -0.05, this.kozep.z); talaj.receiveShadow = true; sc.add(talaj);
    const jarda = new THREE.Mesh(new THREE.PlaneGeometry(X + 16, YD + 16), new THREE.MeshLambertMaterial({ color: '#d3d1cb' }));
    jarda.rotation.x = -Math.PI / 2; jarda.position.set(X / 2, -0.02, YD / 2); jarda.receiveShadow = true; sc.add(jarda);

    // homlokzat-textúra: egy 3 m-es ablakos/erkélyajtós mező
    const homlok = vaszonTex(256, 256, (x, w, h) => {
      x.fillStyle = '#ebe6dd'; x.fillRect(0, 0, w, h);
      x.fillStyle = '#ddd6ca'; x.fillRect(0, h - 10, w, 10);
      const g = x.createLinearGradient(0, 40, 0, 220); g.addColorStop(0, '#8aa2b3'); g.addColorStop(1, '#465867');
      x.fillStyle = g; x.fillRect(54, 40, 148, 178);
      x.strokeStyle = '#343b40'; x.lineWidth = 7; x.strokeRect(54, 40, 148, 178);
      x.lineWidth = 4; x.beginPath(); x.moveTo(128, 40); x.lineTo(128, 218); x.stroke();
      x.fillStyle = 'rgba(255,255,255,.18)'; x.fillRect(62, 48, 30, 160);
    });
    const falAnyag = new THREE.MeshStandardMaterial({ map: homlok, roughness: 0.92, side: THREE.DoubleSide });
    const fodemAnyag = new THREE.MeshStandardMaterial({ color: '#cbc7bf', roughness: 0.95 });
    const valaszAnyag = new THREE.MeshStandardMaterial({ color: '#e3ddd2', roughness: 0.95 });
    const tetoAnyag = new THREE.MeshStandardMaterial({ color: '#8e9396', roughness: 1 });
    const BE = 1.8;
    // az „L” alakú külső körvonal, a homlokzat ettől 1,8 m-rel beljebb (erkélyek)
    const kontur = [[0, 0], [X, 0], [X, YE], [XU, YE], [XU, YD], [0, YD]];
    const belso = [[BE, BE], [X - BE, BE], [X - BE, YE - BE], [XU - BE, YE - BE], [XU - BE, YD - BE], [BE, YD - BE]];
    const lapok = [{ x0: 0, x1: X, y0: 0, y1: YE }, { x0: 0, x1: XU, y0: YE, y1: YD }];   // átfedés nélkül (nincs villódzás)
    const fal = (x1, y1, x2, y2, z, mag) => {
      const L = Math.hypot(x2 - x1, y2 - y1), n = Math.max(1, Math.round(L / 3));
      const geo = new THREE.PlaneGeometry(L, mag); const uv = geo.attributes.uv;
      for (let i = 0; i < uv.count; i++) uv.setX(i, uv.getX(i) * n);
      geo.translate(L / 2, mag / 2, 0);
      const m = new THREE.Mesh(szakaszra(geo, x1, y1, x2, y2, z), falAnyag);
      m.castShadow = m.receiveShadow = true; m.userData.fal = true; return m;
    };
    // erkélyválaszfalak a korlátok végein (a korlátvonaltól a homlokzatig)
    const valaszfal = {};
    for (const k of M.korlatok) {
      const n = KIFELE[k.oldal]; if (!n) continue;
      for (const s of k.szak) {
        const vizsz = Math.abs(s[3] - s[1]) < 0.01;
        if (vizsz !== (n[0] === 0)) continue;              // csak a homlokzattal párhuzamos szakasz végein
        for (const [px, py] of [[s[0], s[1]], [s[2], s[3]]]) {
          const kulcs = `${k.em}:${px.toFixed(1)}:${py.toFixed(1)}`;
          (valaszfal[k.em] ||= new Map()).set(kulcs, [px, py, n]);
        }
      }
    }
    const szintek = [{ em: 0, z: 0, mag: M.meta.szint1 }, ...M.emeletek.map((e) => ({ em: e.em, z: e.z, mag: ME }))];
    const dobozGeo = new THREE.BoxGeometry(1, 1, 1);
    for (const sz of szintek) {
      const g = new THREE.Group(); g.userData.em = sz.em;
      for (const l of lapok) {
        const f = new THREE.Mesh(new THREE.BoxGeometry(l.x1 - l.x0, 0.3, l.y1 - l.y0), fodemAnyag);
        f.position.set((l.x0 + l.x1) / 2, sz.z - 0.15, (l.y0 + l.y1) / 2); f.castShadow = f.receiveShadow = true; g.add(f);
      }
      for (let i = 0; i < belso.length; i++) {
        const [a, b] = [belso[i], belso[(i + 1) % belso.length]];
        g.add(fal(a[0], a[1], b[0], b[1], sz.z, sz.mag - 0.3));
      }
      const vf = [...(valaszfal[sz.em]?.values() || [])];
      if (vf.length) {
        const im = new THREE.InstancedMesh(dobozGeo, valaszAnyag, vf.length), mx = new THREE.Matrix4();
        vf.forEach(([px, py, n], i) => {
          const hossz = BE, cx = px - n[0] * hossz / 2, cy = py - n[1] * hossz / 2;
          mx.compose(new THREE.Vector3(cx, sz.z + (sz.mag - 0.3) / 2, cy), new THREE.Quaternion(),
            new THREE.Vector3(n[0] ? hossz : 0.2, sz.mag - 0.3, n[0] ? 0.2 : hossz));
          im.setMatrixAt(i, mx);
        });
        im.castShadow = im.receiveShadow = true; g.add(im);
      }
      sc.add(g); this.emeletek.push(g);
    }
    // tető + attika a külső körvonalon
    const teto = new THREE.Group(); teto.userData.em = 8;
    for (const l of lapok) {
      const m = new THREE.Mesh(new THREE.BoxGeometry(l.x1 - l.x0, 0.4, l.y1 - l.y0), tetoAnyag);
      m.position.set((l.x0 + l.x1) / 2, tet + 0.2, (l.y0 + l.y1) / 2); m.castShadow = m.receiveShadow = true; teto.add(m);
    }
    for (let i = 0; i < kontur.length; i++) {
      const [a, b] = [kontur[i], kontur[(i + 1) % kontur.length]], L = Math.hypot(b[0] - a[0], b[1] - a[1]);
      const geo = new THREE.BoxGeometry(L + 0.25, 1.0, 0.25); geo.translate(L / 2, 0.9, 0);
      const m = new THREE.Mesh(szakaszra(geo, a[0], a[1], b[0], b[1], tet), fodemAnyag); m.castShadow = true; teto.add(m);
    }
    sc.add(teto); this.emeletek.push(teto);

    // korlátok: kézléc + alsó él + oszlopok (keret) és pálcasor (átlátszó textúra), fokozat szerinti színnel
    const palca = vaszonTex(32, 8, (x, w, h) => { x.clearRect(0, 0, w, h); x.fillStyle = '#fff'; x.fillRect(10, 0, 12, h); });
    for (const f of FOK) {
      this.anyag[f.k] = {
        keret: new THREE.MeshStandardMaterial({ color: sotetit(f.szin, 0.8), metalness: 0.35, roughness: 0.55 }),
        tolt: new THREE.MeshStandardMaterial({ color: f.szin, map: palca, transparent: true, side: THREE.DoubleSide, depthWrite: false, metalness: 0.2, roughness: 0.6 }),
      };
    }
    this.kiemelAnyag = { keret: new THREE.MeshStandardMaterial({ color: '#e65100', emissive: '#a33a00' }),
      tolt: new THREE.MeshStandardMaterial({ color: '#ff7a1a', emissive: '#a33a00', map: palca, transparent: true, side: THREE.DoubleSide, depthWrite: false }) };
    this.jelolAnyag = { keret: new THREE.MeshStandardMaterial({ color: '#111' }),
      tolt: new THREE.MeshStandardMaterial({ color: '#222', map: palca, transparent: true, side: THREE.DoubleSide, depthWrite: false }) };
    const KM = M.meta.korlat_mag;
    for (const k of M.korlatok) {
      const e = M.emeletek.find((x) => x.em === k.em);
      const g = new THREE.Group(); g.userData.id = k.id; g.userData.em = k.em;
      const elemek = (k.elemek && k.elemek.length) ? k.elemek : [{ szak: k.szak }];
      elemek.forEach((el, ei) => {
        const keret = [], tolt = [];
        for (const [x1, y1, x2, y2] of el.szak) {
          const L = Math.hypot(x2 - x1, y2 - y1); if (L < 0.02) continue;
          const put = (gg) => szakaszra(gg, x1, y1, x2, y2, e.z);
          keret.push(put(new THREE.BoxGeometry(L, 0.045, 0.085).translate(L / 2, KM - 0.03, 0)));   // kézléc 80×40
          keret.push(put(new THREE.BoxGeometry(L, 0.04, 0.06).translate(L / 2, 0.14, 0)));         // alsó keret
          const n = Math.max(2, Math.round(L / 1.22) + 1);
          for (let i = 0; i < n; i++) keret.push(put(new THREE.BoxGeometry(0.035, KM, 0.085).translate((L * i) / (n - 1), KM / 2, 0)));
          const pl = new THREE.PlaneGeometry(L, 0.93); const uv = pl.attributes.uv;
          for (let i = 0; i < uv.count; i++) uv.setX(i, uv.getX(i) * (L / 0.11));
          tolt.push(put(pl.translate(L / 2, 0.16 + 0.465, 0)));
        }
        if (!keret.length) return;
        // homloklemezes toldás az elem elején (sötét lemez) – a szerelők látják, hol csatlakoznak a darabok
        if (k.elemek && k.elemek.length > 1) {
          const [x1, y1, x2, y2] = el.tip === 'S' ? el.szak[1] : el.szak[0];
          const lap = new THREE.BoxGeometry(0.04, KM + 0.04, 0.17).translate(0, KM / 2, 0);
          keret.push(szakaszra(lap, x1, y1, x2, y2, e.z));
          if (el.tip === 'S') keret.push(szakaszra(new THREE.BoxGeometry(0.04, KM + 0.04, 0.17).translate(Math.hypot(x2 - x1, y2 - y1), KM / 2, 0), x1, y1, x2, y2, e.z));
        }
        const mk = new THREE.Mesh(mergeGeometries(keret), this.anyag[0].keret);
        const mt = new THREE.Mesh(mergeGeometries(tolt), this.anyag[0].tolt);
        mk.castShadow = true; mk.userData = mt.userData = { id: k.id, ei: k.elemek && k.elemek.length ? ei : -1 }; mt.renderOrder = 2;
        g.add(mk, mt);
      });
      sc.add(g); this.csoportok.set(k.id, g);
      // sorszám-címke a korlát előtt
      const fo = k.szak.reduce((a, s) => (Math.hypot(s[2] - s[0], s[3] - s[1]) > Math.hypot(a[2] - a[0], a[3] - a[1]) ? s : a));
      const n = KIFELE[k.oldal] || [0, -1];
      const sp = new THREE.Sprite(new THREE.SpriteMaterial({ depthTest: true, transparent: true, sizeAttenuation: false }));
      sp.position.set((fo[0] + fo[2]) / 2 + n[0] * 1.3, e.z + 2.05, (fo[1] + fo[3]) / 2 + n[1] * 1.3);
      sp.scale.set(0.074, 0.0325, 1); sp.userData.id = k.id; sp.renderOrder = 5; sp.visible = false;   // állandó képernyőméret
      sc.add(sp); this.cimkek.set(k.id, { sp, k, f: -1 });
    }
    // alaprajz a kiválasztott emelet födémjén
    this.planSik = new THREE.Mesh(new THREE.PlaneGeometry(1, 1), new THREE.MeshBasicMaterial({ transparent: true, opacity: 0.9 }));
    this.planSik.rotation.x = -Math.PI / 2; this.planSik.visible = false; sc.add(this.planSik);
    this.eszak();
    const c = this.c = new OrbitControls(this.cam, r.domElement);
    c.enableDamping = true; c.maxPolarAngle = Math.PI * 0.49; c.minDistance = 4; c.maxDistance = 600;
    // koppintás (húzás nélkül) → korlát
    const ray = new THREE.Raycaster(), p = new THREE.Vector2(); let le = null;
    r.domElement.addEventListener('pointerdown', (e) => (le = [e.clientX, e.clientY]));
    r.domElement.addEventListener('pointerup', (e) => {
      if (!le || Math.hypot(e.clientX - le[0], e.clientY - le[1]) > 7) return;
      const b = r.domElement.getBoundingClientRect();
      p.set(((e.clientX - b.left) / b.width) * 2 - 1, -((e.clientY - b.top) / b.height) * 2 + 1);
      ray.setFromCamera(p, this.cam);
      const cel = [...[...this.csoportok.values()].filter((g) => g.visible).flatMap((g) => g.children),
        ...[...this.cimkek.values()].filter((x) => x.sp.visible).map((x) => x.sp)];
      const hit = ray.intersectObjects(cel, false)[0];
      if (hit) kattKorlat(hit.object.userData.id);
    });
    new ResizeObserver(() => this.meret()).observe(doboz);
    $('#nezetAlap').addEventListener('click', () => { $$('#emeletValaszto3d button').forEach((x) => x.setAttribute('aria-pressed', String(x.dataset.em === '0'))); A.em3d = 0; this.emelet(0); });
    this.meret(); this.alapNezet(); this.szinez();      // előbb a méret, hogy a kamera a képarányhoz igazodjon
    const lep = () => {
      requestAnimationFrame(lep);
      if ($('#v-haromd').hidden) return;
      c.update(); this.cimkeLathato(); r.render(sc, this.cam);
    };
    lep();
  },
  cimkeRajz(x) {
    const f = lathatoFok(fokOf(x.k.id)), akt = x.k.id === A.aktiv;
    const kulcs = f * 10 + (akt ? 1 : 0); if (x.f === kulcs) return; x.f = kulcs;
    const t = vaszonTex(256, 112, (g, w, h) => {
      g.fillStyle = akt ? '#e65100' : '#ffffff'; g.strokeStyle = '#1d2327'; g.lineWidth = 4;
      g.beginPath(); g.roundRect(3, 3, w - 6, h - 6, 14); g.fill(); g.stroke();
      g.fillStyle = FOK[f].szin; g.fillRect(5, 5, 22, h - 10);
      g.fillStyle = akt ? '#fff' : '#1d2327'; g.textAlign = 'center'; g.textBaseline = 'alphabetic';
      g.font = 'bold 50px Arial, Helvetica, sans-serif'; g.fillText(x.k.tipus, 142, 58);
      g.font = 'bold 27px Arial, Helvetica, sans-serif'; g.fillStyle = akt ? '#fff' : '#39434a';
      g.fillText(`${x.k.em}. em${mezo(x.k) ? ' · ' + mezo(x.k) : ''}`, 142, 95);
    }, false);
    x.sp.material.map?.dispose(); x.sp.material.map = t; x.sp.material.needsUpdate = true;
  },
  cimkeLathato() {
    // egy emelet kiválasztásakor annak minden címkéje látszik; teljes nézetben csak a közeliek (ne legyen zsúfolt)
    const cp = this.cam.position;
    for (const x of this.cimkek.values()) {
      const g = this.csoportok.get(x.k.id);
      const lat = g.visible && (A.em3d ? x.k.em === A.em3d : cp.distanceTo(x.sp.position) < 42);
      if (lat) this.cimkeRajz(x);
      x.sp.visible = lat;
    }
  },
  eszak() {
    // a tervlap bal oldala nyugat, az észak kb. 15°-kal jobbra dől
    const sz = A.model.meta.eszak_szog * Math.PI / 180, g = new THREE.Group();
    const nyil = new THREE.Mesh(new THREE.ConeGeometry(2.2, 6, 3), new THREE.MeshLambertMaterial({ color: '#e65100' }));
    nyil.rotation.x = -Math.PI / 2; g.add(nyil);
    g.rotation.y = -sz; g.position.set(-14, 0.3, -12); this.sc.add(g);
    const t = vaszonTex(128, 128, (x) => { x.fillStyle = '#1d2327'; x.font = 'bold 96px Arial'; x.textAlign = 'center'; x.textBaseline = 'middle'; x.fillText('É', 64, 70); }, false);
    const sp = new THREE.Sprite(new THREE.SpriteMaterial({ map: t }));
    sp.scale.set(5, 5, 1); sp.position.set(-14 + Math.sin(sz) * 8, 3, -12 - Math.cos(sz) * 8); this.sc.add(sp);
  },
  meret() {
    const d = $('#haromdVaszon'); if (!this.r || !d.clientWidth) return;
    this.r.setSize(d.clientWidth, d.clientHeight, false);
    this.r.domElement.style.width = '100%'; this.r.domElement.style.height = '100%';
    this.cam.aspect = d.clientWidth / d.clientHeight; this.cam.updateProjectionMatrix();
    // a címke mérete a képernyő magasságához arányos – álló telefonon kisebb, hogy ne csússzanak egymásra
    const f = Math.min(1, Math.max(0.6, this.cam.aspect / 1.3));
    for (const x of this.cimkek.values()) x.sp.scale.set(0.074 * f, 0.0325 * f, 1);
  },
  alapNezet() {
    const k = this.kozep, tav = 118 * Math.max(1, Math.pow(1.45 / (this.cam.aspect || 1.6), 0.65));   // álló telefonon messzebbről
    this.cam.up.set(0, 1, 0);
    this.cam.position.set(k.x - tav * 0.70, k.y + tav * 0.26, k.z - tav * 0.62);  // északnyugatról, enyhén felülről
    this.c.target.copy(k); this.c.update();
  },
  szinez() {
    for (const [id, g] of this.csoportok) {
      for (let i = 0; i < g.children.length; i += 2) {
        const ei = g.children[i].userData.ei;
        let a = this.anyag[lathatoFok(ei >= 0 ? elemFok(id, ei) : fokOf(id))];
        if (A.kijelolt.has(id)) a = this.jelolAnyag;
        if (id === A.aktiv) a = this.kiemelAnyag;
        g.children[i].material = a.keret; g.children[i + 1].material = a.tolt;
      }
    }
  },
  kiemel() { if (this.kesz) this.szinez(); },
  async emelet(em) {
    for (const g of this.emeletek) g.visible = !em || g.userData.em <= em;
    for (const g of this.csoportok.values()) g.visible = !em || g.userData.em <= em;
    // a kiválasztott emelet homlokzata eltűnik, hogy a korlátok, a számok és az alaprajz látszódjanak
    for (const g of this.emeletek) g.children.forEach((m) => { if (m.userData.fal) m.visible = !(em && g.userData.em === em); });
    this.planSik.visible = false;
    if (!em) { this.alapNezet(); return; }
    const e = A.model.emeletek.find((x) => x.em === em), p = e.plan;
    // felülről, kissé délről: észak felül, nyugat balra – mint az alaprajzon
    const k = this.kozep, tav = 128 * Math.max(1, Math.pow(1.1 / (this.cam.aspect || 1.6), 0.75));
    this.cam.up.set(0, 1, 0);
    this.c.target.set(k.x, e.z, k.z);
    this.cam.position.set(k.x, e.z + tav * 0.95, k.z + tav * 0.30);
    this.c.update();
    const url = await planUrl(em);
    new THREE.TextureLoader().load(url, (tx) => {
      tx.colorSpace = THREE.SRGBColorSpace;
      this.planSik.material.map = tx; this.planSik.material.needsUpdate = true;
      this.planSik.scale.set(p.x1 - p.x0, p.y1 - p.y0, 1);
      this.planSik.position.set((p.x0 + p.x1) / 2, e.z + 0.02, (p.y0 + p.y1) / 2);
      this.planSik.visible = A.em3d === em;
    });
  },
  kep() { if (!this.kesz) return null; this.cimkeLathato(); this.r.render(this.sc, this.cam); return this.r.domElement.toDataURL('image/jpeg', 0.9); },
};
async function planUrl(em) {
  if (!A.plan[em]) {
    const bytes = await nyit(b64d(A.b.adatkulcs), await tolt(`plan_${em}.enc`));
    A.plan[em] = URL.createObjectURL(new Blob([bytes], { type: 'image/webp' }));
  }
  return A.plan[em];
}

// ---------------------------------------------------------------------------------------------------------------
// alaprajz (2D)
const P = { vb: null, em: null };
function vbAllit() {
  // a vonalak és a feliratok a képernyőn állandó méretűek maradnak, akárhogy nagyítunk
  const svg = $('#alaprajz'), b = svg.getBoundingClientRect();
  svg.setAttribute('viewBox', P.vb.join(' '));
  const s = Math.max(P.vb[2] / (b.width || 1), P.vb[3] / (b.height || 1));   // méter / képpont
  svg.style.setProperty('--vl', Math.max(0.25, 7 * s));
  svg.style.setProperty('--vk', Math.max(0.5, 13 * s));
  svg.style.setProperty('--vt', 26 * s);
  svg.style.setProperty('--fs', 12.5 * s + 'px');
  svg.classList.toggle('kozel', s < 0.07);          // a mezőjelölés (Ny2, U3 …) csak nagyítva fér el
}
async function rajzol2d(ujEmelet = false) {
  if ($('#v-alaprajz').hidden && !ujEmelet) return;
  const svg = $('#alaprajz'), M = A.model, e = M.emeletek.find((x) => x.em === A.em2d), p = e.plan;
  if (ujEmelet || P.em !== A.em2d) {
    P.em = A.em2d;
    const ks = M.korlatok.filter((k) => k.em === A.em2d);
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const k of ks) for (const s of k.szak) { x0 = Math.min(x0, s[0], s[2]); x1 = Math.max(x1, s[0], s[2]); y0 = Math.min(y0, s[1], s[3]); y1 = Math.max(y1, s[1], s[3]); }
    P.teljes = [x0 - 6, y0 - 6, x1 - x0 + 12, y1 - y0 + 12];
    if (!P.vb || ujEmelet) P.vb = [...P.teljes];
    svg.innerHTML = `<image id="planKep" x="${p.x0}" y="${p.y0}" width="${p.x1 - p.x0}" height="${p.y1 - p.y0}" preserveAspectRatio="none" style="filter:contrast(2.2) brightness(1.05)"/><g id="korlatok2d"></g>`;
    planUrl(A.em2d).then((u) => $('#planKep')?.setAttribute('href', u));
  }
  vbAllit();
  const KI = { Ny: [-1, 0], U: [1, 0], 'É': [0, -1], 'ÉU': [0, 1], D: [0, 1] };
  $('#korlatok2d').innerHTML = M.korlatok.filter((k) => k.em === A.em2d).map((k) => {
    const f = fokOf(k.id), sz = fokSzin(f), akt = k.id === A.aktiv, jel = A.kijelolt.has(k.id);
    const fo = k.szak.reduce((a, s) => (Math.hypot(s[2] - s[0], s[3] - s[1]) > Math.hypot(a[2] - a[0], a[3] - a[1]) ? s : a));
    const [nx, ny] = KI[k.oldal] || [0, -1];
    const tx = (fo[0] + fo[2]) / 2 + nx * 2.2, ty = (fo[1] + fo[3]) / 2 + ny * 2.2;
    const vonal = k.szak.map((s) => `<line x1="${s[0]}" y1="${s[1]}" x2="${s[2]}" y2="${s[3]}"/>`).join('');
    const rov = (s, d) => { const L = Math.hypot(s[2] - s[0], s[3] - s[1]) || 1, ux = (s[2] - s[0]) / L * d, uy = (s[3] - s[1]) / L * d;
      return `<line x1="${s[0] + ux}" y1="${s[1] + uy}" x2="${s[2] - ux}" y2="${s[3] - uy}"/>`; };
    const elemVonal = (k.elemek && k.elemek.length > 1)
      ? k.elemek.map((el, i) => `<g stroke="${fokSzin(elemFok(k.id, i))}" class="vl">${el.szak.map((s) => rov(s, Math.min(0.12, Math.hypot(s[2] - s[0], s[3] - s[1]) / 4))).join('')}</g>`).join('')
      : `<g stroke="${sz}" class="vl">${vonal}</g>`;
    return `<g class="k" data-id="${k.id}">
      <g stroke="transparent" class="vt">${vonal}</g>
      ${akt || jel ? `<g stroke="${akt ? '#e65100' : '#1d2327'}" class="vk">${vonal}</g>` : ''}
      ${elemVonal}
      <text x="${tx}" y="${ty}" text-anchor="middle" dominant-baseline="middle" fill="#1d2327">${k.tipus}${mezo(k) ? `<tspan class="sfx" fill="#56616a"> ${mezo(k)}</tspan>` : ''}</text></g>`;
  }).join('');
}
(() => {
  const svg = $('#alaprajz'), ptr = new Map(); let mozgott = 0, csipes = null;
  const vilag = (cx, cy) => { const b = svg.getBoundingClientRect(), s = Math.max(P.vb[2] / b.width, P.vb[3] / b.height);
    const ox = P.vb[0] + (P.vb[2] - b.width * s) / 2, oy = P.vb[1] + (P.vb[3] - b.height * s) / 2;
    return [ox + (cx - b.left) * s, oy + (cy - b.top) * s, s]; };
  const zoom = (f, cx, cy) => {
    const [wx, wy] = vilag(cx, cy); const w = Math.min(Math.max(P.vb[2] / f, 6), P.teljes[2] * 1.6), r = w / P.vb[2];
    P.vb = [wx - (wx - P.vb[0]) * r, wy - (wy - P.vb[1]) * r, w, P.vb[3] * r]; vbAllit();
  };
  svg.addEventListener('pointerdown', (e) => { svg.setPointerCapture(e.pointerId); ptr.set(e.pointerId, [e.clientX, e.clientY]); mozgott = 0;
    if (ptr.size === 2) { const [a, b] = [...ptr.values()]; csipes = Math.hypot(a[0] - b[0], a[1] - b[1]); } });
  svg.addEventListener('pointermove', (e) => {
    if (!ptr.has(e.pointerId)) return;
    const [px, py] = ptr.get(e.pointerId); ptr.set(e.pointerId, [e.clientX, e.clientY]);
    if (ptr.size === 1) {
      const s = vilag(0, 0)[2]; mozgott += Math.abs(e.clientX - px) + Math.abs(e.clientY - py);
      P.vb[0] -= (e.clientX - px) * s; P.vb[1] -= (e.clientY - py) * s; vbAllit();
    } else if (ptr.size === 2) {
      const [a, b] = [...ptr.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]); mozgott += 10;
      if (csipes) zoom(d / csipes, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2); csipes = d;
    }
  });
  const fel = (e) => {
    if (!ptr.has(e.pointerId)) return;
    ptr.delete(e.pointerId); if (ptr.size < 2) csipes = null;
    if (mozgott < 8 && ptr.size === 0) {
      const el = document.elementFromPoint(e.clientX, e.clientY)?.closest('.k');
      if (el) kattKorlat(el.dataset.id);
    }
  };
  svg.addEventListener('pointerup', fel); svg.addEventListener('pointercancel', (e) => { ptr.delete(e.pointerId); csipes = null; });
  svg.addEventListener('wheel', (e) => { e.preventDefault(); zoom(e.deltaY < 0 ? 1.25 : 0.8, e.clientX, e.clientY); }, { passive: false });
  $$('.nagyito button').forEach((b) => b.addEventListener('click', () => {
    const f = +b.dataset.zoom;
    if (!f) { P.vb = [...P.teljes]; vbAllit(); return; }
    const r = svg.getBoundingClientRect(); zoom(f, r.left + r.width / 2, r.top + r.height / 2);
  }));
})();

// ---------------------------------------------------------------------------------------------------------------
// lista
function epitSzurok() {
  const opt = (v, t) => `<option value="${v}">${t}</option>`;
  $('#szEmelet').innerHTML = opt('', 'mind') + [1, 2, 3, 4, 5, 6, 7].map((e) => opt(e, e + '.')).join('') + opt('0', 'tartalék');
  $('#szOldal').innerHTML = opt('', 'mind') + Object.entries(OLDAL).map(([k, v]) => opt(k, v)).join('');
  $('#szTipus').innerHTML = opt('', 'mind') + Object.keys(A.model.tipusok).map((t) => opt(t, t)).join('');
  const fokok = A.szerep === 'megrendelo' ? [[0, 'gyártás / előkészítés alatt'], ...FOK.slice(MEGRENDELO_ELREJT).map((f) => [f.k, f.nev])] : FOK.map((f) => [f.k, f.nev]);
  $('#szAllapot').innerHTML = opt('', 'mind') + fokok.map(([k, n]) => opt(k, n)).join('');
  $$('.szurok select').forEach((s) => s.addEventListener('change', rajzolLista));
  $('#szKeres').addEventListener('input', rajzolLista);
}
function szurt() {
  const e = $('#szEmelet').value, o = $('#szOldal').value, t = $('#szTipus').value, f = $('#szAllapot').value;
  const q = $('#szKeres').value.trim().toLowerCase().replace(/\s+/g, '');
  return [...A.korlat.values()].filter((k) => (e === '' || k.em === +e) && (o === '' || k.oldal === o) && (t === '' || k.tipus === t)
    && (f === '' || lathatoFok(fokOf(k.id)) === +f)
    && (!q || ('lk_' + k.tipus + mezo(k)).toLowerCase().includes(q.replace(/^lk_?/, 'lk_')) || (k.tipus + mezo(k)).toLowerCase().includes(q)))
    .sort((a, b) => (a.em || 99) - (b.em || 99) || a.tipus.localeCompare(b.tipus) || mezo(a).localeCompare(mezo(b), 'hu', { numeric: true }));
}
function rajzolLista() {
  if (!A.model) return;
  const ks = szurt(), ir = A.szerep !== 'megrendelo', o = osszeg((k) => ks.includes(k));
  $('#listaInfo').textContent = `${ks.length} korlát · ${fmt(o.fm, 1)} m · ${fmt(o.kg)} kg` + (ir ? ' · jelöld be, amelyikeket egyszerre akarod állítani' : '');
  $('#lista').innerHTML = `<thead><tr>${ir ? `<th><input type="checkbox" id="mindJelol" aria-label="Mind"></th>` : ''}<th>Korlát</th><th>Emelet</th><th>Hely</th><th>Állapot</th>${ir ? '<th>Ki, mikor</th>' : ''}</tr></thead><tbody>`
    + ks.map((k) => { const f = fokOf(k.id), a = A.st.allapot[k.id];
      return `<tr class="sor" data-id="${k.id}">${ir ? `<td><input type="checkbox" data-jelol="${k.id}" ${A.kijelolt.has(k.id) ? 'checked' : ''} aria-label="${k.id}"></td>` : ''}
        <td><span class="kod">${nev(k)}</span></td><td>${k.em ? k.em + '.' : 'tartalék'}</td><td class="halv">${k.hely}</td>
        <td><i class="fok" style="background:${fokSzin(f)}"></i>${fokNev(f)}</td>${ir ? `<td class="halv">${a ? a.by + ', ' + ido(a.at) : ''}</td>` : ''}</tr>`; }).join('') + '</tbody>';
  $$('#lista [data-jelol]').forEach((c) => c.addEventListener('click', (e) => { e.stopPropagation(); c.checked ? A.kijelolt.add(c.dataset.jelol) : A.kijelolt.delete(c.dataset.jelol); tomegesSav(); H.kesz && H.szinez(); }));
  $('#mindJelol')?.addEventListener('click', (e) => { ks.forEach((k) => (e.target.checked ? A.kijelolt.add(k.id) : A.kijelolt.delete(k.id))); rajzolLista(); tomegesSav(); });
  $$('#lista tr.sor').forEach((tr) => tr.addEventListener('click', () => nyitKartya(tr.dataset.id)));
}

// ---------------------------------------------------------------------------------------------------------------
// összesítő + jelentés
function osszesitoHtml(jelentes = false) {
  const O = A.model.osszes, meg = A.szerep === 'megrendelo';
  const kesz = osszeg((k) => fokOf(k.id) >= 6), resz = osszeg((k) => fokOf(k.id) === 5), hely = osszeg((k) => fokOf(k.id) >= 4);
  const pct = (a, b) => fmt(b ? a / b * 100 : 0, 1) + ' %';
  const lat = meg ? FOK.slice(MEGRENDELO_ELREJT) : FOK.slice(1);
  const sav = FOK.map((f) => { const n = [...A.korlat.values()].filter((k) => lathatoFok(fokOf(k.id)) === f.k).length;
    return n ? `<div style="width:${n / O.db * 100}%;background:${f.szin}" title="${f.nev}: ${n}"></div>` : ''; }).join('');
  const kum = lat.map((f) => { const o = osszeg((k) => fokOf(k.id) >= f.k);
    return `<tr><td><i class="fok" style="background:${f.szin}"></i>${f.nev}${f.k < 7 ? ' vagy tovább' : ''}</td><td>${o.db}</td><td>${pct(o.db, O.db)}</td><td>${fmt(o.fm, 1)}</td><td>${fmt(o.kg)}</td><td>${fmt(o.m2, 1)}</td></tr>`; }).join('');
  const emSor = [7, 6, 5, 4, 3, 2, 1].map((em) => {
    const ks = A.model.korlatok.filter((k) => k.em === em), o = osszeg((k) => k.em === em), ok = osszeg((k) => k.em === em && fokOf(k.id) >= 6);
    const cellak = (meg ? [{ k: 0 }, ...lat] : FOK).map((f) => { const n = ks.filter((k) => lathatoFok(fokOf(k.id)) === f.k).length;
      return `<td class="c" style="${n ? `background:${FOK[f.k].szin}33` : ''}">${n || ''}</td>`; }).join('');
    return `<tr><td><b>${em}. emelet</b></td>${cellak}<td>${ok.db} / ${ks.length}</td><td>${fmt(ok.kg)} / ${fmt(o.kg)}</td></tr>`;
  }).join('');
  const fejFok = (meg ? [{ nev: 'Gyártás alatt', szin: FOK[0].szin }, ...lat] : FOK).map((f) => `<th title="${f.nev}"><i class="fok" style="background:${f.szin}"></i>${f.rovid && !meg ? f.nev.split(' ')[0] : f.nev.split(' ')[0]}</th>`).join('');
  const tipSor = Object.entries(A.model.tipusok).map(([t, v]) => {
    const kk = osszeg((k) => k.tipus === t && fokOf(k.id) >= 6);
    return `<tr><td>LK_${t}</td><td>${v.alak}</td><td>${fmt(v.hossz, 2)}</td><td>${fmt(v.kg, 1)}</td><td>${v.db}</td><td>${kk.db}</td><td>${fmt(kk.kg)}</td></tr>`;
  }).join('');
  let alv = '';
  if (A.admin && !jelentes) {
    alv = `<h2>Alvállalkozói elszámolás ellenőrzése</h2><p class="al">Csak az admin jelszóval látszik. A mennyiségek a megjelölt fokozat (vagy annál tovább jutott) korlátokból számolnak – ezzel vethető össze a számla és a szállítólevél.</p>`
      + A.admin.alvallalkozok.map((a) => { const o = osszeg((k) => fokOf(k.id) >= a.fokozat);
        const menny = a.mertek === 'm²' ? o.m2 : o.kg, ert = a.ar ? menny * a.ar : null;
        return `<div class="ellenorzes"><h3>${a.szerep}: ${a.nev}</h3>
          <p><b>${FOK[a.fokozat].nev}:</b> ${o.db} db · ${fmt(o.fm, 1)} m · ${fmt(o.kg)} kg · ${fmt(o.m2, 1)} m²</p>
          ${ert !== null ? `<p>Várható számlaérték: <b>${fmt(menny, 1)} ${a.mertek} × ${fmt(a.ar, 2)} ${a.penznem} = ${fmt(ert, 0)} ${a.penznem.split(' ')[0]}</b> (nettó)</p>` : ''}
          <p class="megj">${a.megj}</p></div>`; }).join('');
  }
  return `
    <h2>Állás</h2>
    <div class="nagy-szamok">
      <div><b>${kesz.db} / ${O.db}</b><span>korlát felszerelve · <i>${pct(kesz.db, O.db)}</i></span></div>
      <div><b>${fmt(kesz.kg)} kg</b><span>felszerelve a ${fmt(O.kg)} kg-ból · <i>${pct(kesz.kg, O.kg)}</i></span></div>
      <div><b>${fmt(kesz.fm, 1)} m</b><span>felszerelt kézléc a ${fmt(O.fm, 1)} m-ből</span></div>
      <div style="border-left-color:${FOK[5].szin}"><b>${resz.db}</b><span>részben felszerelve (végdarab nélkül) · ${fmt(resz.kg)} kg</span></div>
      <div style="border-left-color:${FOK[4].szin}"><b>${hely.db}</b><span>korlát a helyszínen vagy már fent · ${fmt(hely.kg)} kg</span></div>
    </div>
    <div class="sav-diagram" aria-hidden="true">${sav}</div>
    <h2>Fokozatonként (az adott fokozatot elért korlátok)</h2>
    <div class="tab-doboz"><table class="tab"><thead><tr><th>Fokozat</th><th>db</th><th>arány</th><th>kézléc m</th><th>tömeg kg</th><th>felület m²</th></tr></thead><tbody>${kum}</tbody>
    <tfoot><tr><td>Teljes megrendelés</td><td>${O.db}</td><td>100 %</td><td>${fmt(O.fm, 1)}</td><td>${fmt(O.kg)}</td><td>${fmt(O.m2, 1)}</td></tr></tfoot></table></div>
    <h2>Emeletenként</h2>
    <div class="tab-doboz"><table class="tab racs"><thead><tr><th>Emelet</th>${fejFok}<th>felszerelve db</th><th>felszerelve kg</th></tr></thead><tbody>${emSor}</tbody></table></div>
    ${A.model.tartalek.length ? `<p class="al">+ ${A.model.tartalek.length} db tartalék (${A.model.tartalek.map((t) => 'LK_' + t.tipus).join(', ')}): megrendelve, de az alaprajzon nincs helye – egyeztetendő.</p>` : ''}
    <h2>Elemek (gyártási darabok)</h2>
    <p class="al">Egy korlát több darabból áll: sarokelem (L-alakú, a rövid szár a behajló véggel), 3,00 m-es panelek és a végdarab, ami helyszíni mérés után készül.</p>
    <div class="tab-doboz"><table class="tab"><thead><tr><th>Elem</th><th>összesen</th>${(meg ? FOK.slice(MEGRENDELO_ELREJT) : FOK.slice(1)).map((f) => `<th><i class="fok" style="background:${f.szin}"></i>${f.nev.split(' ')[0]}</th>`).join('')}</tr></thead><tbody>${['S', 'P', 'V'].map((tp) => {
      const lst = []; for (const k of A.model.korlatok) (k.elemek || []).forEach((e, i) => { if (e.tip === tp) lst.push(elemFok(k.id, i)); });
      return `<tr><td>${ELEMTIP[tp]}</td><td>${lst.length}</td>${(meg ? FOK.slice(MEGRENDELO_ELREJT) : FOK.slice(1)).map((f) => `<td>${lst.filter((x) => x >= f.k).length}</td>`).join('')}</tr>`; }).join('')}</tbody></table></div>
    <p class="al">Egy oszlop azt mutatja, hány elem érte el az adott fokozatot (vagy jutott tovább). A tartalék 104A elemei nincsenek benne.</p>
    <h2>Típusonként</h2>
    <div class="tab-doboz"><table class="tab"><thead><tr><th>Típus</th><th>alak</th><th>kézléc m/db</th><th>kg/db</th><th>db</th><th>felszerelve db</th><th>felszerelve kg</th></tr></thead><tbody>${tipSor}</tbody></table></div>
    ${alv}`;
}
function rajzolOsszesito() {
  if (!A.model) return;
  $('#osszesito').innerHTML = osszesitoHtml() + `<button class="nyomtat" id="nyomtatGomb">Jelentés nyomtatása / PDF</button>
    <p class="lab">Adatforrás: ${A.model.meta.forras}. Tömeg és hossz a korlátkatalógus szerint (Σ ${fmt(A.model.osszes.kg)} kg, ${fmt(A.model.osszes.fm, 1)} m); felület = kézléc × ${String(A.model.meta.korlat_mag).replace('.', ',')} m. Utolsó módosítás: ${ido(A.st.frissitve) || '—'}.</p>`;
  $('#nyomtatGomb').addEventListener('click', jelentes);
}
async function jelentes() {
  const elozo = A.nezet;
  if (!H.kesz) { valt('haromd'); await new Promise((ok) => setTimeout(ok, 400)); }
  const kep = H.kep();
  if (elozo !== A.nezet) valt(elozo);
  const j = $('#jelentes');
  j.innerHTML = `<div class="j-fej"><h1>${A.model.projekt.nev} – készültségi jelentés</h1><span class="j-datum">${ido(new Date().toISOString())}</span></div>
    ${kep ? `<img src="${kep}" alt="Az épület 3D nézete, a korlátok állapot szerint színezve">` : ''}
    <p>${[...(A.szerep === 'megrendelo' ? [{ nev: 'Gyártás / előkészítés alatt', szin: FOK[0].szin }, ...FOK.slice(MEGRENDELO_ELREJT)] : FOK)].map((f) => `<span style="margin-right:10px;font-size:12px"><i class="fok" style="background:${f.szin}"></i>${f.nev}</span>`).join('')}</p>
    ${osszesitoHtml(true)}`;
  j.hidden = false;
  setTimeout(() => { window.print(); j.hidden = true; }, 300);
}

// ---------------------------------------------------------------------------------------------------------------
// napló
function rajzolNaplo() {
  if (!A.model || A.szerep === 'megrendelo') return;
  const n = A.st.naplo.slice(-300).reverse();
  $('#naplo').innerHTML = n.length ? `<ol>${n.map((x) => `<li><time>${ido(x.t)}</time><b>${x.by}</b>: ${x.ids.length === 1 ? nev(A.korlat.get(x.ids[0]) || { tipus: x.ids[0], id: '' }) + (A.korlat.get(x.ids[0])?.em ? ` (${A.korlat.get(x.ids[0]).em}. em.)` : '') : x.ids.length + ' korlát'}${x.elem ? ', ' + x.elem : ''} → <i class="fok" style="background:${FOK[x.f].szin}"></i>${FOK[x.f].nev}</li>`).join('')}</ol>`
    : '<p>Még nincs jelölés.</p>';
}
