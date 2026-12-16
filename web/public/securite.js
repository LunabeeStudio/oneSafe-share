// "Pourquoi c'est sûr" page (oneSafe6_common/share-protocol/SPEC.md §18.9): source repositories from /api/config and the "Version en cours"
// block. The page compares the build-time manifest /hashes.json with SHA-256 digests it recomputes itself from the
// files it downloads (WebCrypto). Every manifest- or server-derived value is inserted with textContent only.
// Only import: i18n.js (French or English from the browser, AMENDMENT-native §13); this page carries no share secret.

import { localizePage, t } from './i18n.js';

localizePage();

const $ = (id) => document.getElementById(id);

const PATH_RE = /^(?!\.{1,2}(\/|$))(?!.*\/\.{1,2}(\/|$))[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*\.(js|html)$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const MAX_FILES = 200;
const CORE_RE = /^(crypto\.js|p2p\/[^/]+\.js)$/; // the encryption core, listed first (display order only)

// ---------------------------------------------------------------- source repositories and contact

function renderRepos(repos) {
  const list = $('source-repos');
  const items = [];
  for (const url of Array.isArray(repos) ? repos : []) {
    if (typeof url !== 'string' || !url.startsWith('https://')) continue;
    const a = document.createElement('a');
    a.href = url;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = url.slice('https://'.length);
    const li = document.createElement('li');
    li.append(a);
    items.push(li);
  }
  list.replaceChildren(...items);
  list.hidden = items.length === 0;
}

function renderAbuse(contact) {
  if (typeof contact !== 'string' || !contact) return;
  let node;
  if (/^https?:\/\//i.test(contact)) {
    node = document.createElement('a');
    node.href = contact;
    node.target = '_blank';
    node.rel = 'noopener noreferrer';
    node.textContent = contact;
  } else if (/^[^\s@]+@[^\s@]+$/.test(contact)) {
    node = document.createElement('a');
    node.href = `mailto:${contact}`;
    node.textContent = contact;
  } else {
    node = document.createTextNode(contact);
  }
  $('abuse-line').replaceChildren(t('common.abuse'), node);
  $('abuse-line').hidden = false;
}

async function loadConfig() {
  try {
    const res = await fetch('/api/config', { credentials: 'same-origin' });
    if (!res.ok) throw new Error(`config ${res.status}`);
    const c = await res.json();
    renderRepos(c.sourceRepos);
    renderAbuse(c.abuseContact);
  } catch {
    renderRepos([]); // unknown list: the text stays, without links
  }
}

// ---------------------------------------------------------------- running version

const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
const sha256Hex = async (bytes) => toHex(await crypto.subtle.digest('SHA-256', bytes));

/** Server SHA, read whatever the HTTP status (a 503 still carries it). */
async function serverSha() {
  try {
    const res = await fetch('/api/health', { cache: 'no-store', credentials: 'same-origin' });
    const body = await res.json();
    return typeof body?.sha === 'string' && body.sha ? body.sha : null;
  } catch {
    return null;
  }
}

/** The build-time manifest, validated strictly; throws on anything unexpected. */
async function manifest() {
  const res = await fetch('/hashes.json', { cache: 'no-cache', credentials: 'same-origin', redirect: 'error' });
  if (!res.ok) throw new Error(t('sec.manifestMissing', { status: res.status }));
  const m = await res.json();
  if (!m || m.v !== 1 || m.algorithm !== 'sha256') throw new Error(t('sec.manifestFormat'));
  if (typeof m.build !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(m.build)) throw new Error(t('sec.manifestInvalid'));
  if (typeof m.aggregate !== 'string' || !HEX64_RE.test(m.aggregate)) throw new Error(t('sec.manifestInvalid'));
  if (!Array.isArray(m.files) || m.files.length === 0 || m.files.length > MAX_FILES) throw new Error(t('sec.manifestInvalid'));
  const seen = new Set();
  for (const f of m.files) {
    if (!f || typeof f.path !== 'string' || !PATH_RE.test(f.path) || seen.has(f.path)) throw new Error(t('sec.manifestInvalid'));
    if (typeof f.sha256 !== 'string' || !HEX64_RE.test(f.sha256)) throw new Error(t('sec.manifestInvalid'));
    seen.add(f.path);
  }
  return m;
}

/** Digest of the file as this page downloads it now (the decoded body, gzip transfer included). */
async function recompute(path) {
  const res = await fetch(`/${path}`, { cache: 'no-cache', credentials: 'same-origin', redirect: 'error' });
  if (!res.ok) throw new Error(`${path} : ${res.status}`);
  return sha256Hex(await res.arrayBuffer());
}

function cell(text, { code = false, label } = {}) {
  const td = document.createElement('td');
  td.setAttribute('role', 'cell');
  if (label) td.dataset.label = label;
  if (code) {
    const c = document.createElement('code');
    c.textContent = text;
    td.append(c);
  } else {
    td.textContent = text;
  }
  return td;
}

function groupRow(title) {
  const tr = document.createElement('tr');
  tr.className = 'group';
  tr.setAttribute('role', 'row');
  const th = document.createElement('th');
  // A heading row inside the single tbody (the e2e count and the id stay stable): one row header, not a column header.
  th.scope = 'row';
  th.setAttribute('role', 'rowheader');
  th.colSpan = 4;
  th.textContent = title;
  tr.append(th);
  return tr;
}

function fileRow(f) {
  const tr = document.createElement('tr');
  tr.setAttribute('role', 'row');
  tr.dataset.path = f.path;
  const result = cell('…', { label: t('sec.colResult') });
  result.className = 'result';
  const local = cell('…', { code: true, label: t('sec.colLocal') });
  tr.append(cell(f.path, { code: true, label: t('sec.colFile') }), cell(f.sha256, { code: true, label: t('sec.colAnnounced') }), local, result);
  return { tr, local, result };
}

function setStatus(result, text) {
  const el = $('version-status');
  el.dataset.result = result;
  el.textContent = text;
}

async function checkVersion() {
  const shaPromise = serverSha();
  let m;
  try {
    m = await manifest();
  } catch (err) {
    const sha = await shaPromise;
    showSha(sha, null);
    setStatus('error', t('sec.cannotCheck', { reason: err?.message || t('sec.unexpected') }));
    return;
  }
  $('version-build').textContent = m.build;
  $('version-aggregate').textContent = m.aggregate;
  showSha(await shaPromise, m.build);

  // Display: the encryption core first, then the other scripts and pages. The aggregate keeps the manifest order.
  const rows = new Map(m.files.map((f) => [f.path, fileRow(f)]));
  const core = m.files.filter((f) => CORE_RE.test(f.path));
  const others = m.files.filter((f) => !CORE_RE.test(f.path));
  const body = [];
  if (core.length) body.push(groupRow(t('sec.groupCore')), ...core.map((f) => rows.get(f.path).tr));
  if (others.length) body.push(groupRow(t('sec.groupOther')), ...others.map((f) => rows.get(f.path).tr));
  $('version-files').replaceChildren(...body);

  if (!globalThis.crypto?.subtle) {
    setStatus('error', t('sec.noSubtle'));
    return;
  }
  let failed = false;
  let mismatch = false;
  const local = await Promise.all(
    m.files.map(async (f) => {
      const row = rows.get(f.path);
      try {
        const hex = await recompute(f.path);
        const same = hex === f.sha256;
        if (!same) mismatch = true;
        row.local.querySelector('code').textContent = hex;
        row.result.textContent = same ? t('sec.same') : t('sec.different');
        row.result.dataset.ok = String(same);
        return hex;
      } catch {
        failed = true;
        row.local.querySelector('code').textContent = '—';
        row.result.textContent = t('sec.unreadable');
        row.result.dataset.ok = 'false';
        return null;
      }
    }),
  );
  if (failed) {
    $('version-aggregate-local').textContent = '—';
    setStatus('error', t('sec.downloadFailed'));
    return;
  }
  // Same listing as `sha256sum` prints ("<hex>  <path>\n"), in the manifest's (bytewise-sorted) order.
  const listing = m.files.map((f, i) => `${local[i]}  ${f.path}\n`).join('');
  let aggregate;
  try {
    aggregate = await sha256Hex(new TextEncoder().encode(listing));
  } catch {
    setStatus('error', t('sec.aggregateFailed'));
    return;
  }
  $('version-aggregate-local').textContent = aggregate;
  if (mismatch || aggregate !== m.aggregate) setStatus('mismatch', t('sec.mismatch'));
  else {
    setStatus('match', t('sec.match'));
  }
}

function showSha(sha, build) {
  $('version-sha').textContent = sha ?? t('sec.unknown');
  if (!build) $('version-build').textContent = t('sec.unknown');
  // `dev` (no commit given) or `-dirty` (a forced deploy of an uncommitted tree): nothing public to compare with.
  const unverifiable = [sha, build].some((v) => v === 'dev' || (typeof v === 'string' && v.endsWith('-dirty')));
  $('version-unverifiable').hidden = !unverifiable;
  const skew = Boolean(sha && build && sha !== build);
  $('version-skew').textContent = skew ? t('sec.skew', { sha, build }) : '';
  $('version-skew').hidden = !skew;
}

$('curl-example').textContent = `curl -s ${location.origin}/crypto.js | sha256sum`;
loadConfig();
checkVersion();
