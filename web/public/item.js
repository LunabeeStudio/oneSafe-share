// Rendering of an `item` container on the recipient page (oneSafe6_common/share-protocol/AMENDMENT-item.md §1.3, §1.4). The item itself is
// parsed by crypto.js `parseItem`; this module only decides how each field is shown. Rules:
//   - a field is masked when `secret` is true or its kind is masked by default; a masked value is not in the DOM
//     until the recipient clicks "Afficher" (the copy button copies it either way);
//   - unknown kinds render as `text`; every value is inserted with textContent (CSS keeps line breaks);
//   - the icon is shown only when its bytes start with the PNG or JPEG magic, as a data: URL of that fixed type
//     (CSP img-src allows data:, never blob:), so an SVG or HTML payload can never be rendered;
//   - no value ever reaches the URL, the document title, the console or telemetry.
// No DOM access at module level (`node --test` imports it): the render function takes the document as a parameter.

import { b64 } from './crypto.js';

export const MASKED_KINDS = new Set(['password', 'creditCardNumber', 'iban', 'socialSecurityNumber', 'otp']);
const PLAIN_KINDS = ['text', 'url', 'email', 'note', 'phone', 'date', 'time', 'dateAndTime', 'number', 'monthYear'];
export const KNOWN_KINDS = new Set([...PLAIN_KINDS, ...MASKED_KINDS]);

/** The kind the page renders: a known kind, or `text` for any other string (forward compatibility, §1.3). */
export const displayKind = (kind) => (KNOWN_KINDS.has(kind) ? kind : 'text');

/** §1.3: masked when flagged secret by the sender or of a kind masked by default (an unknown kind never is). */
export const isMasked = (field) => field?.secret === true || MASKED_KINDS.has(field?.kind);

export const MASK = '••••••••';

/** 'image/png' | 'image/jpeg' from the magic bytes, else null (SVG, GIF, WebP, HTML… are never rendered). */
export function iconType(bytes) {
  if (!(bytes instanceof Uint8Array)) return null;
  if (bytes.length >= 4 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return 'image/png';
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return 'image/jpeg';
  return null;
}

/** A data: URL of the sniffed type for an icon, or null (no icon, or not PNG/JPEG). */
export function iconDataUrl(bytes) {
  const type = iconType(bytes);
  return type ? `data:${type};base64,${b64(bytes)}` : null;
}

/**
 * Fills the item view: `els` = {name, icon, fields} (the `#item-name` heading, the `#item-icon` <img>, the
 * `#item-fields` list). `strings` = {reveal, hide, copy, masked, noLabel, empty}; `copy(value, button)` copies a value
 * (the page gives feedback on the button). Returns the number of rows.
 */
export function renderItem(doc, els, item, { strings, copy }) {
  els.name.textContent = item.name;
  const url = iconDataUrl(item.icon);
  if (url) {
    els.icon.src = url;
    els.icon.hidden = false;
  } else {
    els.icon.removeAttribute('src');
    els.icon.hidden = true;
  }
  const rows = item.fields.map((field, i) => fieldRow(doc, field, i, strings, copy));
  els.fields.replaceChildren(...rows);
  return rows.length;
}

function el(doc, tag, className, text) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(doc, className, text, labelId, id) {
  const b = el(doc, 'button', `ghost ${className}`, text);
  b.type = 'button';
  b.id = id;
  b.setAttribute('aria-labelledby', `${id} ${labelId}`); // "Copier Mot de passe": unique in a list of buttons
  return b;
}

function fieldRow(doc, field, index, strings, copy) {
  const masked = isMasked(field);
  const kind = displayKind(field.kind);
  const value = field.value; // kept in this closure; in the DOM only when shown
  const li = el(doc, 'li', 'item-field');
  li.dataset.kind = kind;
  li.dataset.masked = String(masked);
  const labelId = `item-label-${index}`;
  const label = el(doc, 'span', 'item-label', field.label || strings.noLabel);
  label.id = labelId;
  const shown = el(doc, 'span', 'item-value');
  shown.dir = 'auto';
  const actions = el(doc, 'span', 'item-actions');

  const showValue = () => {
    shown.dataset.revealed = 'true';
    if (value) shown.textContent = value;
    else shown.replaceChildren(el(doc, 'span', 'item-empty', strings.empty));
  };
  const hideValue = () => {
    shown.dataset.revealed = 'false';
    const dots = el(doc, 'span', 'item-mask', MASK);
    dots.setAttribute('aria-hidden', 'true');
    shown.replaceChildren(dots, el(doc, 'span', 'sr-only', strings.masked));
  };

  if (masked) {
    hideValue();
    const reveal = button(doc, 'item-reveal', strings.reveal, labelId, `item-reveal-${index}`);
    reveal.addEventListener('click', () => {
      const open = shown.dataset.revealed !== 'true';
      if (open) showValue();
      else hideValue();
      reveal.dataset.open = String(open);
      reveal.textContent = open ? strings.hide : strings.reveal;
    });
    actions.append(reveal);
  } else {
    showValue();
  }
  const copyBtn = button(doc, 'item-copy', strings.copy, labelId, `item-copy-${index}`);
  copyBtn.addEventListener('click', () => copy(value, copyBtn));
  actions.append(copyBtn);

  const row = el(doc, 'div', 'item-row');
  row.append(shown, actions);
  li.append(label, row);
  return li;
}
