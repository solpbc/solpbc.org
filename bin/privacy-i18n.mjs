#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { SOURCE_LOCALE, dirFor, htmlLang, localeSlug, orderedLocales } from './locale.mjs';
import {
  buildHreflangTags,
  buildPickerHTML,
  escapeHTML,
  inlineHTML,
  pickerStyles,
  readPackagedLocales,
  readPrivacyLocales,
  rewriteAnchorHrefs,
} from './render-pages.mjs';

const SITE_ORIGIN = 'https://solpbc.org';
const PRIVACY_DIR = 'i18n/privacy';
const PRIVACY_MANIFEST = 'i18n/privacy/locales.mjs';
const PRIVACY_HTML = 'public/privacy.html';
const BIDI_ISOLATE_RE = /[\u2066-\u2069]/;
const SLOT_TOKEN_RE = /(\{ \$[A-Za-z][\w-]* \})/g;
const LOOSE_SLOT_RE = /\{\s*\$/;

const BLOCK_TAGS = new Set(['h2', 'h3', 'p', 'li', 'th', 'td']);
const INLINE_TAGS = new Set(['a', 'strong', 'em']);
const CONTAINER_TAGS = new Set(['ul', 'ol', 'div', 'table', 'thead', 'tbody', 'tr']);
const VOID_TAGS = new Set(['hr']);

const ALLOWED_HREF_RE = /^(?:#[^\s"'<>]+|\/[^\s"'<>]*|https?:\/\/[^\s"'<>]+|mailto:[^\s"'<>]+)$/;

const NAMED_ENTITIES = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
};

export function decodeHtmlEntities(text) {
  return text.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (whole, body) => {
    if (body.startsWith('#x') || body.startsWith('#X')) {
      const code = Number.parseInt(body.slice(2), 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : whole;
    }
    if (body.startsWith('#')) {
      const code = Number.parseInt(body.slice(1), 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : whole;
    }
    return NAMED_ENTITIES[body] ?? whole;
  });
}

export function normalizeWhitespace(text) {
  return text.replace(/[ \t\r\n]+/g, ' ').replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
}

function parseAttributes(attrText, context) {
  const attrs = {};
  const trimmed = attrText.trim();
  if (!trimmed) return attrs;
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*"([^"]*)")?/g;
  let last = 0;
  for (const m of trimmed.matchAll(re)) {
    if (trimmed.slice(last, m.index).trim() !== '') {
      throw new Error(`${context}: malformed attribute syntax near ${JSON.stringify(trimmed.slice(last))}`);
    }
    const [, name, value] = m;
    if (value === undefined) {
      throw new Error(`${context}: boolean or unquoted attribute ${JSON.stringify(name)} is not supported`);
    }
    if (Object.hasOwn(attrs, name)) {
      throw new Error(`${context}: duplicate attribute ${JSON.stringify(name)}`);
    }
    attrs[name] = decodeHtmlEntities(value);
    last = m.index + m[0].length;
  }
  if (trimmed.slice(last).trim() !== '') {
    throw new Error(`${context}: trailing malformed attributes ${JSON.stringify(trimmed.slice(last))}`);
  }
  return attrs;
}

function checkAllowedAttrs(attrs, allowed, context) {
  for (const key of Object.keys(attrs)) {
    if (!allowed.has(key)) {
      throw new Error(`${context}: unexpected attribute ${JSON.stringify(key)}`);
    }
  }
}

function contentHash8(en, tags) {
  return createHash('sha256')
    .update(`${en}\0${JSON.stringify(tags)}`)
    .digest('hex')
    .slice(0, 8);
}

function findMatchingDivEnd(html, contentOpenEnd) {
  const re = /<\/?div\b[^>]*>/gi;
  re.lastIndex = contentOpenEnd;
  let depth = 1;
  for (let m = re.exec(html); m; m = re.exec(html)) {
    if (m[0].startsWith('</')) {
      depth -= 1;
      if (depth === 0) return { innerEnd: m.index, closeEnd: m.index + m[0].length };
    } else {
      depth += 1;
    }
  }
  throw new Error('privacy.html: unmatched <div class="content">');
}

function parseInlineFragment(innerHtml, context) {
  const tags = [];
  const slots = {};
  const stack = [];
  const pairCloseByOpen = new Map();
  const tokenRe = /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)(\s[^<>]*)?(\/?)>/g;

  let out = '';
  let last = 0;
  for (const m of innerHtml.matchAll(tokenRe)) {
    const textChunk = innerHtml.slice(last, m.index);
    if (textChunk.includes('<') || textChunk.includes('>')) {
      throw new Error(`${context}: stray angle bracket in text`);
    }
    out += decodeHtmlEntities(textChunk).replace(/[ \t\r\n]+/g, ' ');

    const [, closingSlash, rawName, rawAttrs = '', selfClose] = m;
    const tag = rawName.toLowerCase();
    if (selfClose) {
      throw new Error(`${context}: unsupported self-closing inline tag <${tag}/>`);
    }
    if (!INLINE_TAGS.has(tag)) {
      throw new Error(`${context}: unsupported inline tag <${closingSlash}${tag}>`);
    }

    let canonicalTag;
    if (closingSlash) {
      if (rawAttrs.trim()) throw new Error(`${context}: closing tag </${tag}> cannot have attributes`);
      const open = stack.pop();
      if (!open || open.tag !== tag) {
        throw new Error(`${context}: unbalanced closing tag </${tag}>`);
      }
      canonicalTag = `</${tag}>`;
      tags.push(canonicalTag);
      const k = tags.length;
      const slotName = `slot-${k}`;
      slots[slotName] = `[${k}]`;
      pairCloseByOpen.set(open.slotName, slotName);
      out += `{ $${slotName} }`;
    } else {
      const attrs = parseAttributes(rawAttrs, `${context} <${tag}>`);
      if (tag === 'a') {
        if (stack.some((entry) => entry.tag === 'a')) {
          throw new Error(`${context}: nested <a> tags are not allowed`);
        }
        checkAllowedAttrs(attrs, new Set(['href']), `${context} <a>`);
        if (!attrs.href || !ALLOWED_HREF_RE.test(attrs.href)) {
          throw new Error(`${context}: invalid or missing href ${JSON.stringify(attrs.href)}`);
        }
        canonicalTag = `<a href="${escapeHTML(attrs.href)}">`;
      } else {
        checkAllowedAttrs(attrs, new Set(), `${context} <${tag}>`);
        canonicalTag = `<${tag}>`;
      }
      tags.push(canonicalTag);
      const k = tags.length;
      const slotName = `slot-${k}`;
      slots[slotName] = `[${k}]`;
      stack.push({ tag, slotName });
      out += `{ $${slotName} }`;
    }

    last = m.index + m[0].length;
  }

  const tail = innerHtml.slice(last);
  if (tail.includes('<') || tail.includes('>')) {
    throw new Error(`${context}: stray angle bracket in trailing text`);
  }
  out += decodeHtmlEntities(tail).replace(/[ \t\r\n]+/g, ' ');

  if (stack.length > 0) {
    throw new Error(`${context}: unclosed inline tag <${stack[stack.length - 1].tag}>`);
  }

  const en = out.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
  if (!en) {
    throw new Error(`${context}: empty block text`);
  }
  return { en, slots, tags, pairCloseByOpen };
}

export function buildTagPairs(tags, context = 'block') {
  const stack = [];
  const openToClose = new Map();
  const closeToOpen = new Map();
  const openSlotSet = new Set();
  const closeSlotSet = new Set();

  for (let i = 0; i < tags.length; i += 1) {
    const raw = tags[i];
    const slotName = `slot-${i + 1}`;
    const closeMatch = /^<\/(a|strong|em)>$/.exec(raw);
    if (closeMatch) {
      const top = stack.pop();
      if (!top || top.tag !== closeMatch[1]) {
        throw new Error(`${context}: invalid closing tag ${raw} at ${slotName}`);
      }
      openToClose.set(top.slotName, slotName);
      closeToOpen.set(slotName, top.slotName);
      closeSlotSet.add(slotName);
      continue;
    }
    const openMatch = /^<(a|strong|em)(\s[^<>]*)?>$/.exec(raw);
    if (!openMatch) {
      throw new Error(`${context}: disallowed tag ${JSON.stringify(raw)} at ${slotName}`);
    }
    const tag = openMatch[1];
    const attrs = parseAttributes(openMatch[2] ?? '', `${context} ${slotName}`);
    if (tag === 'a') {
      checkAllowedAttrs(attrs, new Set(['href']), `${context} ${slotName}`);
      if (!attrs.href || !ALLOWED_HREF_RE.test(attrs.href)) {
        throw new Error(`${context}: invalid href in ${raw}`);
      }
    } else {
      checkAllowedAttrs(attrs, new Set(), `${context} ${slotName}`);
    }
    stack.push({ tag, slotName });
    openSlotSet.add(slotName);
  }

  if (stack.length > 0) {
    throw new Error(`${context}: unclosed tag at ${stack[stack.length - 1].slotName}`);
  }
  return { openToClose, closeToOpen, openSlotSet, closeSlotSet };
}

export function renderInlineSlots(text, block, { prefixedSlug = null } = {}) {
  const ctx = `block ${block.id}`;
  if (typeof text !== 'string' || !text.trim()) {
    throw new Error(`${ctx}: translation text must be a non-empty string`);
  }
  if (/[\r\n]/.test(text)) {
    throw new Error(`${ctx}: translation text must be single-line`);
  }
  if (BIDI_ISOLATE_RE.test(text)) {
    throw new Error(`${ctx}: translation text contains forbidden bidi isolation characters`);
  }

  const slotEntries = Object.entries(block.slots ?? {});
  const expectedSlots = new Set(slotEntries.map(([name]) => name));
  const { openToClose, closeToOpen, openSlotSet, closeSlotSet } = buildTagPairs(block.tags ?? [], ctx);

  // Verify slots map matches tags array 1:1.
  if (slotEntries.length !== (block.tags ?? []).length) {
    throw new Error(`${ctx}: slots count (${slotEntries.length}) differs from tags count (${(block.tags ?? []).length})`);
  }

  const parts = text.split(SLOT_TOKEN_RE);
  const used = new Set();
  const stack = [];
  let out = '';

  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (i % 2 === 0) {
      if (LOOSE_SLOT_RE.test(part)) {
        throw new Error(`${ctx}: malformed slot token in ${JSON.stringify(part)}`);
      }
      out += escapeHTML(part);
      continue;
    }

    const slotName = part.slice(3, -2);
    if (!expectedSlots.has(slotName)) {
      throw new Error(`${ctx}: unknown slot ${part}`);
    }
    if (used.has(slotName)) {
      throw new Error(`${ctx}: repeated slot ${part}`);
    }
    used.add(slotName);

    const tagIdx = Number(slotName.slice('slot-'.length)) - 1;
    let tagHtml = block.tags[tagIdx];

    if (openSlotSet.has(slotName)) {
      if (tagHtml.startsWith('<a ') && stack.some((openName) => {
        const openIdx = Number(openName.slice('slot-'.length)) - 1;
        return block.tags[openIdx].startsWith('<a ');
      })) {
        throw new Error(`${ctx}: nested <a> slot ${part} is not allowed`);
      }
      stack.push(slotName);
    } else if (closeSlotSet.has(slotName)) {
      const top = stack.pop();
      if (top !== closeToOpen.get(slotName)) {
        throw new Error(`${ctx}: crossed or unbalanced slot ${part}`);
      }
    } else {
      throw new Error(`${ctx}: slot ${part} has no tag binding`);
    }

    if (prefixedSlug && tagHtml.startsWith('<a ')) {
      tagHtml = rewriteAnchorHrefs(tagHtml, prefixedSlug);
    }
    out += tagHtml;
  }

  if (stack.length > 0) {
    throw new Error(`${ctx}: unclosed slot { $${stack[stack.length - 1]} }`);
  }
  for (const name of expectedSlots) {
    if (!used.has(name)) {
      throw new Error(`${ctx}: missing slot { $${name} }`);
    }
  }
  return out;
}

export function renderPlainValue(text, block) {
  const ctx = `block ${block.id}`;
  if (typeof text !== 'string' || !text.trim()) {
    throw new Error(`${ctx}: translation text must be a non-empty string`);
  }
  if (/[\r\n]/.test(text)) {
    throw new Error(`${ctx}: translation text must be single-line`);
  }
  if (BIDI_ISOLATE_RE.test(text)) {
    throw new Error(`${ctx}: translation text contains forbidden bidi isolation characters`);
  }
  if (LOOSE_SLOT_RE.test(text)) {
    throw new Error(`${ctx}: unexpected slot token in plain-text block`);
  }
  return escapeHTML(text);
}

export function parsePrivacyHtml(html) {
  const blocks = [];
  const anchors = [];
  const datedRows = [];
  const headingLinks = [];
  const seenIds = new Map();

  const registerId = (baseId) => {
    const count = (seenIds.get(baseId) ?? 0) + 1;
    seenIds.set(baseId, count);
    return count === 1 ? baseId : `${baseId}.${count}`;
  };

  // 1. <title>
  const titleMatch = /<title>([\s\S]*?)<\/title>/i.exec(html);
  if (!titleMatch) throw new Error('privacy.html: missing <title>');
  if (titleMatch[1].includes('<') || titleMatch[1].includes('>')) {
    throw new Error('privacy.html: unexpected markup inside <title>');
  }
  const titleText = normalizeWhitespace(decodeHtmlEntities(titleMatch[1]));
  blocks.push({
    n: 0,
    id: registerId('privacy.meta.title'),
    risk: 'legal',
    tag: 'title',
    section: 'Page title',
    en: titleText,
    tr: '',
    slots: {},
    tags: [],
    span: {
      kind: 'title',
      innerStart: titleMatch.index + '<title>'.length,
      innerEnd: titleMatch.index + titleMatch[0].length - '</title>'.length,
      rawInner: titleMatch[1],
    },
  });

  // 2. <meta name="description" content="...">
  const descMatch = /<meta\s+name="description"\s+content="([^"]*)"\s*>/i.exec(html);
  if (!descMatch) throw new Error('privacy.html: missing <meta name="description">');
  const descText = normalizeWhitespace(decodeHtmlEntities(descMatch[1]));
  const contentAttrIdx = descMatch[0].indexOf('content="');
  blocks.push({
    n: 0,
    id: registerId('privacy.meta.description'),
    risk: 'legal',
    tag: 'meta',
    section: 'Meta description',
    en: descText,
    tr: '',
    slots: {},
    tags: [],
    span: {
      kind: 'meta-description',
      valueStart: descMatch.index + contentAttrIdx + 'content="'.length,
      valueEnd: descMatch.index + contentAttrIdx + 'content="'.length + descMatch[1].length,
      rawInner: descMatch[1],
    },
  });

  // 3. <h1>...</h1>
  const h1Match = /<h1(\s[^<>]*)?>([\s\S]*?)<\/h1>/i.exec(html);
  if (!h1Match) throw new Error('privacy.html: missing <h1>');
  const h1Attrs = parseAttributes(h1Match[1] ?? '', 'privacy.html <h1>');
  checkAllowedAttrs(h1Attrs, new Set(['lang']), 'privacy.html <h1>');
  const h1Inline = parseInlineFragment(h1Match[2], 'privacy.html <h1>');
  blocks.push({
    n: 0,
    id: registerId('privacy.page.h1'),
    risk: 'legal',
    tag: 'h1',
    en: h1Inline.en,
    tr: '',
    slots: h1Inline.slots,
    tags: h1Inline.tags,
    span: {
      kind: 'element',
      openEnd: h1Match.index + `<h1${h1Match[1] ?? ''}>`.length - 1,
      innerStart: h1Match.index + `<h1${h1Match[1] ?? ''}>`.length,
      innerEnd: h1Match.index + h1Match[0].length - '</h1>'.length,
      hasLangAttr: Object.hasOwn(h1Attrs, 'lang'),
      rawInner: h1Match[2],
    },
  });

  // 4. <p class="updated">...</p>
  const updatedMatch = /<p(\s[^>]*class="updated"[^>]*)>([\s\S]*?)<\/p>/i.exec(html);
  if (!updatedMatch) throw new Error('privacy.html: missing <p class="updated">');
  const updatedAttrs = parseAttributes(updatedMatch[1], 'privacy.html <p class="updated">');
  checkAllowedAttrs(updatedAttrs, new Set(['class', 'lang']), 'privacy.html <p class="updated">');
  const updatedInline = parseInlineFragment(updatedMatch[2], 'privacy.html <p class="updated">');
  blocks.push({
    n: 0,
    id: registerId('privacy.page.updated'),
    risk: 'legal',
    tag: 'p',
    section: 'Page header',
    en: updatedInline.en,
    tr: '',
    slots: updatedInline.slots,
    tags: updatedInline.tags,
    span: {
      kind: 'element',
      openEnd: updatedMatch.index + `<p${updatedMatch[1]}>`.length - 1,
      innerStart: updatedMatch.index + `<p${updatedMatch[1]}>`.length,
      innerEnd: updatedMatch.index + updatedMatch[0].length - '</p>'.length,
      hasLangAttr: Object.hasOwn(updatedAttrs, 'lang'),
      rawInner: updatedMatch[2],
    },
  });

  // Placeholder slot for heading-link aria-label (filled once headings are parsed).
  const headingLinkBlockIndex = blocks.length;
  blocks.push(null);

  // 5. <div class="content">...</div>
  const contentOpenMatch = /<div\s+class="content">/i.exec(html);
  if (!contentOpenMatch) throw new Error('privacy.html: missing <div class="content">');
  const contentStart = contentOpenMatch.index + contentOpenMatch[0].length;
  const { innerEnd: contentEnd, closeEnd: contentCloseEnd } = findMatchingDivEnd(html, contentStart);

  // Walk tokens inside <div class="content"> structurally.
  let pos = contentStart;
  let section = 'intro';
  let inDatedTable = false;
  let datedTbodySpan = null;
  let thCol = 0;

  const findClosingTag = (tagName, searchFrom) => {
    const closeRe = new RegExp(`<(\\/?)${tagName}\\b[^>]*>`, 'gi');
    closeRe.lastIndex = searchFrom;
    let depth = 1;
    for (let m = closeRe.exec(html); m; m = closeRe.exec(html)) {
      if (m.index >= contentEnd) break;
      if (m[1]) {
        depth -= 1;
        if (depth === 0) return { innerEnd: m.index, closeEnd: m.index + m[0].length };
      } else {
        depth += 1;
      }
    }
    throw new Error(`privacy.html: unclosed <${tagName}> inside <div class="content">`);
  };

  while (pos < contentEnd) {
    const nextLt = html.indexOf('<', pos);
    if (nextLt === -1 || nextLt >= contentEnd) {
      const stray = html.slice(pos, contentEnd).trim();
      if (stray) throw new Error(`privacy.html: unexpected bare text in content: ${JSON.stringify(stray.slice(0, 80))}`);
      break;
    }

    const between = html.slice(pos, nextLt).trim();
    if (between) {
      throw new Error(`privacy.html: unexpected bare text between elements: ${JSON.stringify(between.slice(0, 80))}`);
    }

    // Ignore HTML comments if present.
    if (html.startsWith('<!--', nextLt)) {
      const commentEnd = html.indexOf('-->', nextLt + 4);
      if (commentEnd === -1 || commentEnd >= contentEnd) {
        throw new Error('privacy.html: unclosed HTML comment');
      }
      pos = commentEnd + 3;
      continue;
    }

    const tagClose = html.indexOf('>', nextLt);
    if (tagClose === -1 || tagClose >= contentEnd) {
      throw new Error('privacy.html: malformed tag inside <div class="content">');
    }
    const fullTag = html.slice(nextLt, tagClose + 1);
    const tagMatch = /^<(\/?)([a-zA-Z][a-zA-Z0-9-]*)(\s[\s\S]*)?>$/.exec(fullTag);
    if (!tagMatch) {
      throw new Error(`privacy.html: unparseable tag ${JSON.stringify(fullTag)}`);
    }
    const [, closingSlash, rawName, rawAttrs = ''] = tagMatch;
    const tag = rawName.toLowerCase();

    if (VOID_TAGS.has(tag)) {
      if (closingSlash || rawAttrs.trim()) {
        throw new Error(`privacy.html: unexpected form of <${tag}>: ${fullTag}`);
      }
      if (section === 'changelog') section = 'closing';
      pos = tagClose + 1;
      continue;
    }

    if (CONTAINER_TAGS.has(tag)) {
      if (closingSlash) {
        if (tag === 'table' && inDatedTable) inDatedTable = false;
        pos = tagClose + 1;
        continue;
      }
      const attrs = parseAttributes(rawAttrs, `privacy.html <${tag}>`);
      if (tag === 'div') {
        checkAllowedAttrs(attrs, new Set(['class', 'tabindex']), 'privacy.html <div>');
        if (attrs.class !== 'table-scroll') {
          throw new Error(`privacy.html: unexpected div class ${JSON.stringify(attrs.class)}`);
        }
      } else if (tag === 'table') {
        checkAllowedAttrs(attrs, new Set(['class']), 'privacy.html <table>');
        if (attrs.class && attrs.class !== 'dated') {
          throw new Error(`privacy.html: unexpected table class ${JSON.stringify(attrs.class)}`);
        }
        inDatedTable = attrs.class === 'dated';
      } else if (tag === 'tbody') {
        checkAllowedAttrs(attrs, new Set(['lang']), 'privacy.html <tbody>');
        if (inDatedTable) {
          const tbodyEnd = findClosingTag('tbody', tagClose + 1);
          const tbodyInner = html.slice(tagClose + 1, tbodyEnd.innerEnd);
          const rowMatches = [...tbodyInner.matchAll(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi)];
          if (rowMatches.length === 0) {
            throw new Error('privacy.html: dated table <tbody> has no rows');
          }
          // Verify nothing non-whitespace sits outside <tr>...</tr>.
          let cursor = 0;
          for (const rm of rowMatches) {
            if (tbodyInner.slice(cursor, rm.index).trim() !== '') {
              throw new Error('privacy.html: unexpected content outside <tr> in dated <tbody>');
            }
            datedRows.push(rm[0]);
            cursor = rm.index + rm[0].length;
          }
          if (tbodyInner.slice(cursor).trim() !== '') {
            throw new Error('privacy.html: unexpected trailing content in dated <tbody>');
          }
          datedTbodySpan = {
            openStart: nextLt,
            openEnd: tagClose,
            innerStart: tagClose + 1,
            innerEnd: tbodyEnd.innerEnd,
            closeEnd: tbodyEnd.closeEnd,
            hasLangAttr: Object.hasOwn(attrs, 'lang'),
          };
          pos = tbodyEnd.closeEnd;
          continue;
        }
      } else if (tag === 'tr') {
        checkAllowedAttrs(attrs, new Set(), 'privacy.html <tr>');
        thCol = 0;
      } else {
        checkAllowedAttrs(attrs, new Set(), `privacy.html <${tag}>`);
      }
      pos = tagClose + 1;
      continue;
    }

    if (!closingSlash && BLOCK_TAGS.has(tag)) {
      const attrs = parseAttributes(rawAttrs, `privacy.html <${tag}>`);
      const blockEnd = findClosingTag(tag, tagClose + 1);
      const innerStart = tagClose + 1;
      const innerEnd = blockEnd.innerEnd;
      let innerHtml = html.slice(innerStart, innerEnd);

      if (tag === 'h2' || tag === 'h3') {
        checkAllowedAttrs(attrs, new Set(['id', 'lang']), `privacy.html <${tag}>`);
        if (!attrs.id) throw new Error(`privacy.html: <${tag}> missing required id anchor`);
        section = attrs.id;

        const hlMatch = /<a\s+href="(#[^"]+)"\s+class="heading-link"\s+aria-label="([^"]*)">#<\/a>\s*$/i.exec(innerHtml);
        if (!hlMatch) {
          throw new Error(`privacy.html: <${tag} id="${attrs.id}"> missing trailing .heading-link anchor`);
        }
        if (hlMatch[1] !== `#${attrs.id}`) {
          throw new Error(`privacy.html: heading-link href ${hlMatch[1]} does not match #${attrs.id}`);
        }
        const labelAttrStart = innerStart + hlMatch.index + hlMatch[0].indexOf('aria-label="') + 'aria-label="'.length;
        const labelAttrEnd = labelAttrStart + hlMatch[2].length;
        headingLinks.push({
          anchorId: attrs.id,
          label: normalizeWhitespace(decodeHtmlEntities(hlMatch[2])),
          rawValue: hlMatch[2],
          valueStart: labelAttrStart,
          valueEnd: labelAttrEnd,
        });
        anchors.push({ tag, id: attrs.id, hasHeadingLink: true });

        const headingBodyEnd = innerStart + hlMatch.index;
        innerHtml = innerHtml.slice(0, hlMatch.index);
        const parsed = parseInlineFragment(innerHtml, `privacy.html <${tag} id="${attrs.id}">`);
        blocks.push({
          n: 0,
          id: registerId(`privacy.${attrs.id}.heading`),
          risk: 'legal',
          tag,
          en: parsed.en,
          tr: '',
          slots: parsed.slots,
          tags: parsed.tags,
          span: {
            kind: 'element',
            openEnd: tagClose,
            innerStart,
            innerEnd: headingBodyEnd,
            hasLangAttr: Object.hasOwn(attrs, 'lang'),
            rawInner: innerHtml,
          },
        });
      } else if (tag === 'p') {
        checkAllowedAttrs(attrs, new Set(['id', 'lang']), 'privacy.html <p>');
        if (attrs.id) {
          anchors.push({ tag, id: attrs.id, hasHeadingLink: false });
        }
        const parsed = parseInlineFragment(innerHtml, `privacy.html <p${attrs.id ? ` id="${attrs.id}"` : ''}>`);
        const baseId = attrs.id
          ? `privacy.${attrs.id}`
          : `privacy.${section}.p.${contentHash8(parsed.en, parsed.tags)}`;
        const row = {
          n: 0,
          id: registerId(baseId),
          risk: 'legal',
          tag: 'p',
          en: parsed.en,
          tr: '',
          slots: parsed.slots,
          tags: parsed.tags,
          span: {
            kind: 'element',
            openEnd: tagClose,
            innerStart,
            innerEnd,
            hasLangAttr: Object.hasOwn(attrs, 'lang'),
            rawInner: innerHtml,
          },
        };
        if (section === 'closing') row.section = 'Closing note';
        blocks.push(row);
      } else if (tag === 'li') {
        checkAllowedAttrs(attrs, new Set(['lang']), 'privacy.html <li>');
        const parsed = parseInlineFragment(innerHtml, `privacy.html <li> in #${section}`);
        const baseId = `privacy.${section}.li.${contentHash8(parsed.en, parsed.tags)}`;
        blocks.push({
          n: 0,
          id: registerId(baseId),
          risk: 'legal',
          tag: 'li',
          en: parsed.en,
          tr: '',
          slots: parsed.slots,
          tags: parsed.tags,
          span: {
            kind: 'element',
            openEnd: tagClose,
            innerStart,
            innerEnd,
            hasLangAttr: Object.hasOwn(attrs, 'lang'),
            rawInner: innerHtml,
          },
        });
      } else if (tag === 'th') {
        checkAllowedAttrs(attrs, new Set(['lang']), 'privacy.html <th>');
        thCol += 1;
        const parsed = parseInlineFragment(innerHtml, `privacy.html <th> in #${section}`);
        blocks.push({
          n: 0,
          id: registerId(`privacy.${section}.th.${thCol}`),
          risk: 'legal',
          tag: 'th',
          en: parsed.en,
          tr: '',
          slots: parsed.slots,
          tags: parsed.tags,
          span: {
            kind: 'element',
            openEnd: tagClose,
            innerStart,
            innerEnd,
            hasLangAttr: Object.hasOwn(attrs, 'lang'),
            rawInner: innerHtml,
          },
        });
      } else if (tag === 'td') {
        checkAllowedAttrs(attrs, new Set(['lang']), 'privacy.html <td>');
        const parsed = parseInlineFragment(innerHtml, `privacy.html <td> in #${section}`);
        const baseId = `privacy.${section}.td.${contentHash8(parsed.en, parsed.tags)}`;
        blocks.push({
          n: 0,
          id: registerId(baseId),
          risk: 'legal',
          tag: 'td',
          en: parsed.en,
          tr: '',
          slots: parsed.slots,
          tags: parsed.tags,
          span: {
            kind: 'element',
            openEnd: tagClose,
            innerStart,
            innerEnd,
            hasLangAttr: Object.hasOwn(attrs, 'lang'),
            rawInner: innerHtml,
          },
        });
      }

      pos = blockEnd.closeEnd;
      continue;
    }

    throw new Error(`privacy.html: unexpected tag ${JSON.stringify(fullTag)} inside <div class="content">`);
  }

  if (headingLinks.length === 0) {
    throw new Error('privacy.html: no .heading-link anchors found');
  }
  const headingLinkLabels = new Set(headingLinks.map((hl) => hl.label));
  if (headingLinkLabels.size !== 1) {
    throw new Error(`privacy.html: .heading-link aria-label values disagree: ${JSON.stringify([...headingLinkLabels])}`);
  }
  const [headingLinkLabel] = headingLinkLabels;
  blocks[headingLinkBlockIndex] = {
    n: 0,
    id: registerId('privacy.ui.heading-link'),
    risk: 'legal',
    tag: 'aria-label',
    section: 'Section permalink label',
    en: headingLinkLabel,
    tr: '',
    slots: {},
    tags: [],
    span: {
      kind: 'heading-links',
      links: headingLinks,
    },
  };

  for (let i = 0; i < blocks.length; i += 1) {
    blocks[i].n = i + 1;
  }

  return {
    html,
    blocks,
    anchors,
    datedRows,
    datedTbodySpan,
    contentBounds: { start: contentStart, end: contentEnd, closeEnd: contentCloseEnd },
  };
}

export function toPublicRow(block) {
  const row = {
    n: block.n,
    id: block.id,
    risk: block.risk,
    tag: block.tag,
  };
  if (block.section) row.section = block.section;
  row.en = block.en;
  row.tr = block.tr ?? '';
  row.slots = block.slots;
  row.tags = block.tags;
  return row;
}

export function parseJsonlFile(filePath) {
  const raw = readFileSync(filePath, 'utf8');
  const rows = [];
  const seen = new Set();
  const lines = raw.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx].trim();
    if (!line) continue;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch (err) {
      throw new Error(`${filePath}:${idx + 1}: invalid JSON: ${err.message}`);
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      throw new Error(`${filePath}:${idx + 1}: row must be a JSON object`);
    }
    if (typeof obj.id !== 'string' || !obj.id.trim()) {
      throw new Error(`${filePath}:${idx + 1}: missing string id`);
    }
    if (seen.has(obj.id)) {
      throw new Error(`${filePath}:${idx + 1}: duplicate block id ${obj.id}`);
    }
    seen.add(obj.id);
    if (typeof obj.en !== 'string') {
      throw new Error(`${filePath}:${idx + 1}: missing string en for ${obj.id}`);
    }
    if (typeof obj.tr !== 'string') {
      throw new Error(`${filePath}:${idx + 1}: missing string tr for ${obj.id}`);
    }
    if (obj.slots !== undefined && (typeof obj.slots !== 'object' || obj.slots === null || Array.isArray(obj.slots))) {
      throw new Error(`${filePath}:${idx + 1}: slots must be an object for ${obj.id}`);
    }
    if (obj.tags !== undefined && !Array.isArray(obj.tags)) {
      throw new Error(`${filePath}:${idx + 1}: tags must be an array for ${obj.id}`);
    }
    rows.push(obj);
  }
  return rows;
}

function sameSlots(a, b) {
  const objA = a ?? {};
  const objB = b ?? {};
  const keysA = Object.keys(objA);
  const keysB = Object.keys(objB);
  if (keysA.length !== keysB.length) return false;
  for (const key of keysA) {
    if (!Object.prototype.hasOwnProperty.call(objB, key) || objA[key] !== objB[key]) return false;
  }
  return true;
}

function rowMatchesEnglish(row, block) {
  return (
    row.en === block.en &&
    sameSlots(row.slots, block.slots) &&
    JSON.stringify(row.tags ?? []) === JSON.stringify(block.tags)
  );
}

function validateRowText(row, block, { allowEmpty = false } = {}) {
  if (!row.tr.trim()) {
    if (allowEmpty) return;
    throw new Error(`block ${block.id}: empty tr`);
  }
  if (block.tag === 'title' || block.tag === 'meta' || block.tag === 'aria-label') {
    renderPlainValue(row.tr, block);
  } else {
    renderInlineSlots(row.tr, block);
  }
}

export function listCommittedPrivacyFiles(root) {
  const dir = join(root, PRIVACY_DIR);
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((name) => name.endsWith('.jsonl'))
    .map((name) => name.slice(0, -'.jsonl'.length))
    .sort((a, b) => a.localeCompare(b, 'en'));
}

function validateCommittedRowStructure(row, filePath) {
  const ctx = `${filePath}: block ${row.id}`;
  if (!row.en.trim()) {
    throw new Error(`${ctx} has empty en`);
  }
  if (/[\r\n]/.test(row.en)) {
    throw new Error(`${ctx} has newline in en`);
  }
  if (!row.tr.trim()) {
    throw new Error(`${ctx} has empty tr`);
  }
  if (/[\r\n]/.test(row.tr)) {
    throw new Error(`${ctx} has newline in tr`);
  }
  if (BIDI_ISOLATE_RE.test(row.tr)) {
    throw new Error(`${ctx} contains bidi isolation characters`);
  }

  const tags = row.tags ?? [];
  const slots = row.slots ?? {};
  for (let i = 0; i < tags.length; i += 1) {
    if (typeof tags[i] !== 'string') {
      throw new Error(`${ctx} has non-string tag at index ${i}`);
    }
  }
  buildTagPairs(tags, ctx);

  const slotKeys = Object.keys(slots);
  if (slotKeys.length !== tags.length) {
    throw new Error(`${ctx}: slots count (${slotKeys.length}) does not match tags count (${tags.length})`);
  }
  for (let i = 0; i < tags.length; i += 1) {
    const key = `slot-${i + 1}`;
    const expected = `[${i + 1}]`;
    if (slots[key] !== expected) {
      throw new Error(`${ctx}: expected slots.${key} === ${JSON.stringify(expected)}`);
    }
  }

  const syntheticBlock = { id: row.id, tag: row.tag, slots, tags };
  if (row.tag === 'title' || row.tag === 'meta' || row.tag === 'aria-label') {
    if (tags.length > 0) {
      throw new Error(`${ctx}: plain ${row.tag} block cannot carry inline tags`);
    }
    renderPlainValue(row.en, syntheticBlock);
    renderPlainValue(row.tr, syntheticBlock);
  } else {
    renderInlineSlots(row.en, syntheticBlock);
    renderInlineSlots(row.tr, syntheticBlock);
  }
}

export function validatePrivacyManifestAndFiles(root, { strict = false, englishDoc = null } = {}) {
  const packaged = readPackagedLocales(root);
  const packagedNonSource = new Set(packaged.filter((loc) => loc !== SOURCE_LOCALE));
  const doc = englishDoc ?? parsePrivacyHtml(readFileSync(join(root, PRIVACY_HTML), 'utf8'));
  const blockById = new Map(doc.blocks.map((b) => [b.id, b]));

  const committedLocales = listCommittedPrivacyFiles(root);
  for (const loc of committedLocales) {
    if (loc === SOURCE_LOCALE || !packagedNonSource.has(loc)) {
      throw new Error(`${PRIVACY_DIR}/${loc}.jsonl: ${loc} is not a packaged non-source locale`);
    }
  }

  const expectedManifest = orderedLocales([SOURCE_LOCALE, ...committedLocales]);
  const actualManifest = readPrivacyLocales(root);
  if (JSON.stringify(actualManifest) !== JSON.stringify(expectedManifest)) {
    throw new Error(
      `${PRIVACY_MANIFEST} (${JSON.stringify(actualManifest)}) disagrees with ${PRIVACY_DIR}/*.jsonl (${JSON.stringify(expectedManifest)})`
    );
  }

  const rowsByLocale = new Map();
  const localeReports = {};

  for (const loc of committedLocales) {
    const filePath = join(root, PRIVACY_DIR, `${loc}.jsonl`);
    const rows = parseJsonlFile(filePath);
    if (rows.length === 0) {
      throw new Error(`${filePath}: empty translation file (0 blocks)`);
    }
    const byId = new Map();
    let translated = 0;
    let keptEnglish = 0;
    let fallbackChanged = 0;
    let orphaned = 0;

    for (const row of rows) {
      // Validate every committed row's own structural integrity before staleness classification,
      // so malformed/disallowed tags or broken inline slots always fail closed.
      validateCommittedRowStructure(row, filePath);
      byId.set(row.id, row);

      const block = blockById.get(row.id);
      if (!block) {
        orphaned += 1;
        continue;
      }
      if (!rowMatchesEnglish(row, block)) {
        fallbackChanged += 1;
        continue;
      }
      validateRowText(row, block, { allowEmpty: false });
      if (row.tr === block.en) keptEnglish += 1;
      else translated += 1;
    }

    let fallbackMissing = 0;
    for (const block of doc.blocks) {
      if (!byId.has(block.id)) fallbackMissing += 1;
    }

    const stale = fallbackMissing > 0 || fallbackChanged > 0 || orphaned > 0;
    if (strict && stale) {
      throw new Error(
        `${filePath}: out of date with ${PRIVACY_HTML} ` +
          `(missing=${fallbackMissing}, changed=${fallbackChanged}, orphaned=${orphaned})`
      );
    }

    rowsByLocale.set(loc, byId);
    localeReports[loc] = {
      state: stale ? 'stale' : 'current',
      total: doc.blocks.length,
      translated,
      kept_english: keptEnglish,
      fallback_missing: fallbackMissing,
      fallback_changed: fallbackChanged,
      orphaned,
    };
  }

  return {
    englishDoc: doc,
    privacyLocales: expectedManifest,
    rowsByLocale,
    localeReports,
  };
}

function localizeNavAndFooter(html, renderCatalog, locale, inlineMap) {
  const t = (id) => renderCatalog(locale, id, [], { useIsolating: false });
  const navHtml = [
    '        <nav>',
    `            <a href="/">${escapeHTML(t('solpbc.site.chrome.solpbc'))}</a>`,
    `            <a href="/blog/">${escapeHTML(t('solpbc.site.chrome.blog'))}</a>`,
    `            <a href="/articles">${escapeHTML(t('solpbc.site.chrome.articles'))}</a>`,
    `            <a href="/bylaws">${escapeHTML(t('solpbc.site.chrome.bylaws'))}</a>`,
    `            <a href="/privacy">${escapeHTML(t('solpbc.site.chrome.privacy'))}</a>`,
    `            <a href="/contact">${escapeHTML(t('solpbc.site.chrome.contact'))}</a>`,
    '        </nav>',
  ].join('\n');

  const navRe = /[ \t]*<nav>[\s\S]*?<\/nav>/;
  if (!navRe.test(html)) throw new Error('privacy.html: missing <nav>');
  let out = html.replace(navRe, navHtml);

  const backText = escapeHTML(t('solpbc.site.chrome.solpbcorg'));
  const copyrightRaw = t('solpbc.site.chrome.n2026solpbcsolpbcorgprivacybylawsarticles');
  const copyrightSlots = inlineMap['solpbc.site.chrome.n2026solpbcsolpbcorgprivacybylawsarticles'];
  const copyrightHtml = inlineHTML(copyrightRaw, copyrightSlots, true);
  const footerHtml = [
    '        <footer>',
    `            <a href="/">${backText}</a>`,
    `            <p class="copyright">${copyrightHtml}</p>`,
    '        </footer>',
  ].join('\n');

  const footerRe = /[ \t]*<footer>[\s\S]*?<\/footer>/;
  if (!footerRe.test(out)) throw new Error('privacy.html: missing <footer>');
  out = out.replace(footerRe, footerHtml);
  return out;
}

function rewriteAnchorsPreservingDatedTbody(html, slug) {
  const datedRe = /(<table\s+class="dated">[\s\S]*?<tbody\b[^>]*>)([\s\S]*?)(<\/tbody>)/i;
  const match = datedRe.exec(html);
  if (!match) return rewriteAnchorHrefs(html, slug);
  const bodyStart = match.index + match[1].length;
  const bodyEnd = bodyStart + match[2].length;
  return (
    rewriteAnchorHrefs(html.slice(0, bodyStart), slug) +
    html.slice(bodyStart, bodyEnd) +
    rewriteAnchorHrefs(html.slice(bodyEnd), slug)
  );
}

const LOCALIZED_PRIVACY_CSS = `
/* Korean is written with spaces, so a line ends at one and never inside a word. */
html:lang(ko) { word-break: keep-all; overflow-wrap: break-word; }
/* Burmese marks stack above and below letters, so heading lines need extra room. */
html:lang(my) :is(h1, h2, h3) { line-height: 1.65; }
nav { text-transform: none; }
nav a { display: inline-block; white-space: nowrap; }
`;

export function renderPrivacyPage(root, renderCatalog, locale, options = {}) {
  const englishDoc = options.englishDoc ?? parsePrivacyHtml(readFileSync(join(root, PRIVACY_HTML), 'utf8'));
  const privacyLocales = orderedLocales(options.privacyLocales ?? readPrivacyLocales(root));
  const prefixed = Boolean(options.prefixed);
  const rowsMap = options.rowsById ?? null;
  const isTranslated = locale !== SOURCE_LOCALE && rowsMap !== null;
  const allowEmpty = Boolean(options.allowEmpty);
  const slug = localeSlug(locale);
  const route = { align: 'left', theme: 'paper', pickerTarget: '/privacy' };

  // Bare English when zero translations exist: byte-identical to committed public/privacy.html.
  if (locale === SOURCE_LOCALE && !prefixed && privacyLocales.length === 1) {
    return {
      html: englishDoc.html,
      stats: { translated: 0, keptEnglish: 0, fallbackEnglish: englishDoc.blocks.length },
    };
  }

  let html = englishDoc.html;
  const stats = { translated: 0, keptEnglish: 0, fallbackEnglish: 0 };

  if (isTranslated) {
    const edits = [];

    for (const block of englishDoc.blocks) {
      const row = rowsMap.get(block.id);
      const matched = Boolean(row && rowMatchesEnglish(row, block) && row.tr.trim() !== '');
      if (row && rowMatchesEnglish(row, block)) {
        validateRowText(row, block, { allowEmpty });
      }

      const useText = matched ? row.tr : block.en;
      const isEnglishBlock = !matched || row.tr === block.en;
      if (!matched) stats.fallbackEnglish += 1;
      else if (row.tr === block.en) stats.keptEnglish += 1;
      else stats.translated += 1;

      if (block.span.kind === 'title') {
        edits.push({
          start: block.span.innerStart,
          end: block.span.innerEnd,
          replacement: renderPlainValue(useText, block),
        });
      } else if (block.span.kind === 'meta-description') {
        edits.push({
          start: block.span.valueStart,
          end: block.span.valueEnd,
          replacement: renderPlainValue(useText, block),
        });
      } else if (block.span.kind === 'heading-links') {
        const escapedLabel = renderPlainValue(useText, block);
        for (const hl of block.span.links) {
          edits.push({
            start: hl.valueStart,
            end: hl.valueEnd,
            replacement: escapedLabel,
          });
        }
      } else if (block.span.kind === 'element') {
        const renderedInner = renderInlineSlots(useText, block);
        edits.push({
          start: block.span.innerStart,
          end: block.span.innerEnd,
          replacement: renderedInner,
        });
        if (isEnglishBlock && !block.span.hasLangAttr) {
          edits.push({
            start: block.span.openEnd,
            end: block.span.openEnd,
            replacement: ' lang="en"',
          });
        }
      }
    }

    if (englishDoc.datedTbodySpan && !englishDoc.datedTbodySpan.hasLangAttr) {
      edits.push({
        start: englishDoc.datedTbodySpan.openEnd,
        end: englishDoc.datedTbodySpan.openEnd,
        replacement: ' lang="en"',
      });
    }

    // Apply edits from end to start so offsets stay exact.
    edits.sort((a, b) => (b.start !== a.start ? b.start - a.start : b.end - a.end));
    for (const edit of edits) {
      html = html.slice(0, edit.start) + edit.replacement + html.slice(edit.end);
    }

    const inlineMap = JSON.parse(readFileSync(join(root, 'i18n/templates/inline.json'), 'utf8'));
    html = localizeNavAndFooter(html, renderCatalog, locale, inlineMap);
  } else {
    stats.fallbackEnglish = englishDoc.blocks.length;
  }

  const effectiveLocale = isTranslated ? locale : SOURCE_LOCALE;
  html = html.replace(
    /<html lang="en">/,
    `<html lang="${escapeHTML(htmlLang(effectiveLocale))}" dir="${escapeHTML(dirFor(effectiveLocale))}">`
  );

  // Picker/hreflang locale cluster (include previewed locale if previewing an uncommitted locale).
  const pickerLocales = isTranslated && !privacyLocales.includes(locale)
    ? orderedLocales([...privacyLocales, locale])
    : privacyLocales;
  const multiPrivacy = pickerLocales.length > 1;

  // Canonical + reciprocal hreflang.
  const canonicalUrl = isTranslated
    ? `${SITE_ORIGIN}/${slug}/privacy`
    : `${SITE_ORIGIN}/privacy`;
  const emitHreflang = multiPrivacy && (isTranslated || (!prefixed && locale === SOURCE_LOCALE));
  html = html.replace(
    /^([ \t]*)<link rel="canonical" href="[^"]*">/m,
    (_, indent) => {
      const canonLine = `${indent}<link rel="canonical" href="${escapeHTML(canonicalUrl)}">`;
      return emitHreflang
        ? `${canonLine}\n${buildHreflangTags(pickerLocales, '/privacy', indent)}`
        : canonLine;
    }
  );

  if (prefixed) {
    html = rewriteAnchorsPreservingDatedTbody(html, slug);
  }

  // Inject CSS (localized typography + language picker styles when active).
  let extraCss = '';
  if (isTranslated) {
    extraCss += LOCALIZED_PRIVACY_CSS.trimStart();
  }
  if (multiPrivacy) {
    extraCss += pickerStyles(route).trimStart();
  }
  if (extraCss) {
    html = html.replace(/^([ \t]*)<\/style>/m, (_, indent) => `${extraCss}${indent}</style>`);
  }

  if (multiPrivacy) {
    const picker = buildPickerHTML(renderCatalog, effectiveLocale, pickerLocales, route, prefixed, {
      currentIsExactPage: prefixed && (isTranslated || locale === SOURCE_LOCALE),
    });
    html = html.replace(/([ \t]*)<\/footer>/, (_, indent) => `${indent}${picker}\n${indent}</footer>`);
  }

  return { html, stats };
}

export function writePrivacyLocalesManifest(root, locales) {
  const ordered = orderedLocales([SOURCE_LOCALE, ...locales]);
  const content =
    '// Generated by bin/privacy-i18n.mjs; do not edit by hand.\n' +
    `export const PRIVACY_LOCALES = ${JSON.stringify(ordered, null, 2)};\n`;
  mkdirSync(join(root, PRIVACY_DIR), { recursive: true });
  writeFileSync(join(root, PRIVACY_MANIFEST), content);
  return ordered;
}

export function importPrivacyLocale(root, locale, inputPath) {
  const packaged = readPackagedLocales(root);
  if (locale === SOURCE_LOCALE || !packaged.includes(locale)) {
    throw new Error(`Not a packaged translated language: ${locale}`);
  }
  const englishDoc = parsePrivacyHtml(readFileSync(join(root, PRIVACY_HTML), 'utf8'));
  const rows = parseJsonlFile(inputPath);
  const byId = new Map(rows.map((r) => [r.id, r]));
  const expectedIds = new Set(englishDoc.blocks.map((b) => b.id));

  const extra = rows.filter((r) => !expectedIds.has(r.id)).map((r) => r.id);
  if (extra.length > 0) {
    throw new Error(`Extra block id(s) not in current public/privacy.html: ${extra.slice(0, 10).join(', ')}`);
  }
  const missing = englishDoc.blocks.filter((b) => !byId.has(b.id)).map((b) => b.id);
  if (missing.length > 0) {
    throw new Error(`Missing ${missing.length} block(s): ${missing.slice(0, 10).join(', ')}`);
  }

  const canonicalRows = [];
  let translated = 0;
  let keptEnglish = 0;

  for (const block of englishDoc.blocks) {
    const row = byId.get(block.id);
    if (!rowMatchesEnglish(row, block)) {
      throw new Error(`English changed or tags/slots differ for block ${block.n} (${block.id})`);
    }
    validateRowText(row, block, { allowEmpty: false });
    if (row.tr === block.en) keptEnglish += 1;
    else translated += 1;

    const out = toPublicRow(block);
    out.tr = row.tr;
    canonicalRows.push(out);
  }

  mkdirSync(join(root, PRIVACY_DIR), { recursive: true });
  const target = join(root, PRIVACY_DIR, `${locale}.jsonl`);
  writeFileSync(target, canonicalRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
  const locales = writePrivacyLocalesManifest(root, listCommittedPrivacyFiles(root));

  return { target, total: canonicalRows.length, translated, keptEnglish, locales };
}

export function verifyPrivacyHtml(html, locale, deliveredRows, englishDoc, { prefixed = true } = {}) {
  const errors = [];
  const wantLang = htmlLang(locale);
  const wantDir = dirFor(locale);
  const slug = localeSlug(locale);

  const htmlTagMatch = /<html\b[^>]*>/i.exec(html);
  if (!htmlTagMatch || !htmlTagMatch[0].includes(`lang="${wantLang}"`) || !htmlTagMatch[0].includes(`dir="${wantDir}"`)) {
    errors.push(`expected <html lang="${wantLang}" dir="${wantDir}">, got ${htmlTagMatch ? htmlTagMatch[0] : '(missing)'}`);
  }

  if (BIDI_ISOLATE_RE.test(html)) {
    errors.push('document contains Unicode bidi isolation characters (U+2066..U+2069)');
  }

  let parsed;
  try {
    parsed = parsePrivacyHtml(html);
  } catch (err) {
    errors.push(`failed to parse rendered HTML: ${err.message}`);
    return errors;
  }

  if (JSON.stringify(parsed.anchors) !== JSON.stringify(englishDoc.anchors)) {
    errors.push(`section anchors differ (${parsed.anchors.length} rendered vs ${englishDoc.anchors.length} English)`);
  }

  if (JSON.stringify(parsed.datedRows) !== JSON.stringify(englishDoc.datedRows)) {
    errors.push(`dated rows under Recent changes differ (${parsed.datedRows.length} rendered vs ${englishDoc.datedRows.length} English)`);
  }

  if (deliveredRows.length !== englishDoc.blocks.length) {
    errors.push(`delivered JSONL has ${deliveredRows.length} rows, English page has ${englishDoc.blocks.length} blocks`);
    return errors;
  }
  if (parsed.blocks.length !== englishDoc.blocks.length) {
    errors.push(`rendered page has ${parsed.blocks.length} blocks, English page has ${englishDoc.blocks.length} blocks`);
    return errors;
  }

  const deliveredById = new Map(deliveredRows.map((r) => [r.id, r]));

  for (let i = 0; i < englishDoc.blocks.length; i += 1) {
    const enBlock = englishDoc.blocks[i];
    const gotBlock = parsed.blocks[i];
    const delivered = deliveredById.get(enBlock.id);

    if (!delivered) {
      errors.push(`delivered JSONL missing block ${enBlock.n} (${enBlock.id})`);
      continue;
    }
    if (!rowMatchesEnglish(delivered, enBlock)) {
      errors.push(`delivered JSONL block ${enBlock.n} (${enBlock.id}) does not match current English`);
      continue;
    }
    if (gotBlock.tag !== enBlock.tag) {
      errors.push(`block ${enBlock.n} (${enBlock.id}): tag ${gotBlock.tag} != ${enBlock.tag}`);
      continue;
    }

    if (enBlock.tag === 'title' || enBlock.tag === 'meta' || enBlock.tag === 'aria-label') {
      const expectedEscaped = renderPlainValue(delivered.tr, enBlock);
      const actualRaw = enBlock.tag === 'aria-label'
        ? gotBlock.span.links[0].rawValue
        : gotBlock.span.rawInner;
      if (actualRaw !== expectedEscaped) {
        errors.push(
          `block ${enBlock.n} (${enBlock.id}): text differs\n  page: ${actualRaw.slice(0, 180)}\n  rows: ${expectedEscaped.slice(0, 180)}`
        );
      }
      continue;
    }

    const expectedHtml = renderInlineSlots(delivered.tr, enBlock, {
      prefixedSlug: prefixed ? slug : null,
    });
    const actualHtml = gotBlock.span.rawInner;
    if (actualHtml !== expectedHtml) {
      errors.push(
        `block ${enBlock.n} (${enBlock.id}): content or inline tags differ\n  page: ${actualHtml.slice(0, 200)}\n  rows: ${expectedHtml.slice(0, 200)}`
      );
    }
  }

  return errors;
}

function readExpectedBaseCsp(root) {
  const headersFile = readFileSync(join(root, 'public/_headers'), 'utf8');
  const match = /^\s*Content-Security-Policy:\s*(.+)$/m.exec(headersFile);
  if (!match) throw new Error('missing Content-Security-Policy in public/_headers');
  return match[1].trim();
}

export async function verifyLiveOrigin(root, origin, locale, deliveredRows, englishDoc, fetchImpl = fetch) {
  const slug = localeSlug(locale);
  const wantLang = htmlLang(locale);
  const expectedCsp = readExpectedBaseCsp(root);
  const baseOrigin = origin.replace(/\/+$/, '');
  const errors = [];

  const targets = [
    {
      label: `explicit /${slug}/privacy`,
      url: `${baseOrigin}/${slug}/privacy`,
      headers: { 'User-Agent': 'Mozilla/5.0' },
      prefixed: true,
      expectVary: false,
    },
    {
      label: `bare /privacy (Accept-Language: ${locale})`,
      url: `${baseOrigin}/privacy`,
      headers: { 'User-Agent': 'Mozilla/5.0', 'Accept-Language': locale },
      prefixed: false,
      expectVary: true,
    },
  ];

  for (const target of targets) {
    const res = await fetchImpl(target.url, { headers: target.headers, redirect: 'manual' });
    if (res.status !== 200) {
      errors.push(`${target.label}: expected HTTP 200, got ${res.status}`);
      continue;
    }
    const contentLang = res.headers.get('content-language');
    if (contentLang !== wantLang) {
      errors.push(`${target.label}: Content-Language=${JSON.stringify(contentLang)}, expected ${JSON.stringify(wantLang)}`);
    }
    const vary = res.headers.get('vary') ?? '';
    const hasVaryAl = vary.toLowerCase().split(',').map((s) => s.trim()).includes('accept-language');
    if (target.expectVary && !hasVaryAl) {
      errors.push(`${target.label}: expected Vary: Accept-Language, got ${JSON.stringify(vary)}`);
    }
    if (!target.expectVary && hasVaryAl) {
      errors.push(`${target.label}: unexpected Vary: Accept-Language (${JSON.stringify(vary)})`);
    }
    if (res.headers.get('set-cookie')) {
      errors.push(`${target.label}: unexpected Set-Cookie header`);
    }
    const csp = res.headers.get('content-security-policy');
    if (csp !== expectedCsp) {
      errors.push(`${target.label}: CSP mismatch: ${JSON.stringify(csp)}`);
    }

    const body = await res.text();
    const htmlErrors = verifyPrivacyHtml(body, locale, deliveredRows, englishDoc, { prefixed: target.prefixed });
    for (const err of htmlErrors) {
      errors.push(`${target.label}: ${err}`);
    }
  }

  return errors;
}

export function getPrivacyStatus(root) {
  const packaged = readPackagedLocales(root).filter((loc) => loc !== SOURCE_LOCALE);
  const { englishDoc, localeReports } = validatePrivacyManifestAndFiles(root, { strict: false });
  const locales = {};
  for (const loc of packaged) {
    locales[loc] = localeReports[loc] ?? {
      state: 'untranslated',
      total: englishDoc.blocks.length,
      translated: 0,
      kept_english: 0,
      fallback_missing: englishDoc.blocks.length,
      fallback_changed: 0,
      orphaned: 0,
    };
  }
  return { total_blocks: englishDoc.blocks.length, locales };
}

function usage() {
  return `Usage: node bin/privacy-i18n.mjs <command> [options]

Commands:
  extract [--rev <git-ref>] [--out <file>]
      Extract current English blocks from public/privacy.html as JSONL.
  import <locale> <file.jsonl>
      Strictly validate and import a locale's JSONL into i18n/privacy/<locale>.jsonl
      and update i18n/privacy/locales.mjs.
  preview <locale> <file.jsonl> --out <file.html> [--bare]
      Render a standalone HTML preview from a draft or finished JSONL without mutating tracked files.
  status [--json]
      Report per-locale coverage (translated, kept_english, fallback_missing, fallback_changed, orphaned).
  check [--strict]
      Validate public/privacy.html, i18n/privacy/locales.mjs, and committed i18n/privacy/*.jsonl.
      --strict also exits 1 if any committed locale has stale or missing blocks.
  verify <locale> <file.jsonl> [--page <file.html>] [--bare] [--url <origin>]
      Compare a rendered file or live origin (default https://solpbc.org) word for word
      against the delivered JSONL, including inline tags, anchors, headers, and dated rows.
`;
}

function flagVal(args, name, fallback = null) {
  const idx = args.indexOf(name);
  if (idx === -1) return fallback;
  if (idx + 1 >= args.length) throw new Error(`${name} requires a value`);
  return args[idx + 1];
}

async function runCli(argv) {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h') {
    process.stdout.write(usage());
    return 0;
  }

  if (cmd === 'extract') {
    const rev = flagVal(rest, '--rev');
    const outPath = flagVal(rest, '--out');
    for (let i = 0; i < rest.length; i += 1) {
      if (rest[i] === '--rev' || rest[i] === '--out') { i += 1; continue; }
      throw new Error(`Unknown argument for extract: ${rest[i]}\nUsage: node bin/privacy-i18n.mjs extract [--rev <ref>] [--out <file>]`);
    }
    const html = rev
      ? execFileSync('git', ['-C', root, 'show', `${rev}:${PRIVACY_HTML}`], { encoding: 'utf8' })
      : readFileSync(join(root, PRIVACY_HTML), 'utf8');
    const doc = parsePrivacyHtml(html);
    const jsonl = doc.blocks.map((b) => JSON.stringify(toPublicRow(b))).join('\n') + '\n';
    if (outPath) {
      mkdirSync(dirname(resolve(outPath)), { recursive: true });
      writeFileSync(outPath, jsonl);
      const words = doc.blocks.reduce(
        (sum, b) => sum + b.en.replace(SLOT_TOKEN_RE, ' ').trim().split(/\s+/).filter(Boolean).length,
        0
      );
      console.log(`ok extract: ${doc.blocks.length} blocks, ${words} words -> ${outPath}`);
    } else {
      process.stdout.write(jsonl);
    }
    return 0;
  }

  if (cmd === 'import') {
    const [locale, filePath, ...extra] = rest;
    if (!locale || !filePath || extra.length) {
      throw new Error('Usage: node bin/privacy-i18n.mjs import <locale> <file.jsonl>');
    }
    const res = importPrivacyLocale(root, locale, resolve(filePath));
    console.log(
      `ok import ${locale}: ${res.total} blocks (${res.translated} translated, ${res.keptEnglish} English) -> ${res.target}`
    );
    return 0;
  }

  if (cmd === 'preview') {
    const outPath = flagVal(rest, '--out');
    const bare = rest.includes('--bare');
    const positionals = [];
    for (let i = 0; i < rest.length; i += 1) {
      if (rest[i] === '--out') { i += 1; continue; }
      if (rest[i] === '--bare') continue;
      positionals.push(rest[i]);
    }
    const [locale, filePath, ...extra] = positionals;
    if (!locale || !filePath || !outPath || extra.length) {
      throw new Error('Usage: node bin/privacy-i18n.mjs preview <locale> <file.jsonl> --out <file.html> [--bare]');
    }
    const packaged = readPackagedLocales(root);
    if (locale === SOURCE_LOCALE || !packaged.includes(locale)) {
      throw new Error(`Not a packaged translated language: ${locale}`);
    }
    const rows = parseJsonlFile(resolve(filePath));
    const rowsById = new Map(rows.map((r) => [r.id, r]));
    const { render } = await import(pathToFileURL(join(root, 'i18n/generated/esm/solpbc-org/api.mjs')).href);
    const { html, stats } = renderPrivacyPage(root, render, locale, {
      prefixed: !bare,
      rowsById,
      allowEmpty: true,
    });
    // Inline /static/tokens.css in standalone preview output so opening the file directly
    // from disk (file://) renders with the site's colors, borders, and focus outlines.
    const tokensPath = join(root, 'public/static/tokens.css');
    const previewHtml = existsSync(tokensPath)
      ? html.replace(
          '<link rel="stylesheet" href="/static/tokens.css">',
          `<style>\n${readFileSync(tokensPath, 'utf8').trimEnd()}\n    </style>`
        )
      : html;
    const dest = resolve(outPath);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, previewHtml);
    console.log(
      `ok preview ${locale}: ${stats.translated} translated, ${stats.keptEnglish} kept English, ${stats.fallbackEnglish} fell back to English -> ${dest}`
    );
    return 0;
  }

  if (cmd === 'status') {
    let asJson = false;
    for (const arg of rest) {
      if (arg === '--json') asJson = true;
      else throw new Error(`Unknown argument for status: ${arg}\nUsage: node bin/privacy-i18n.mjs status [--json]`);
    }
    const status = getPrivacyStatus(root);
    if (asJson) {
      console.log(JSON.stringify(status, null, 2));
      return 0;
    }
    console.log(`privacy.html: ${status.total_blocks} blocks`);
    for (const [loc, info] of Object.entries(status.locales)) {
      console.log(
        `  ${loc.padEnd(8)} ${info.state.padEnd(13)} translated=${info.translated} kept_en=${info.kept_english} missing=${info.fallback_missing} changed=${info.fallback_changed} orphaned=${info.orphaned}`
      );
    }
    return 0;
  }

  if (cmd === 'check') {
    let strict = false;
    for (const arg of rest) {
      if (arg === '--strict') strict = true;
      else throw new Error(`Unknown argument for check: ${arg}\nUsage: node bin/privacy-i18n.mjs check [--strict]`);
    }
    const { englishDoc, privacyLocales, rowsByLocale, localeReports } = validatePrivacyManifestAndFiles(root, { strict });
    const { render } = await import(pathToFileURL(join(root, 'i18n/generated/esm/solpbc-org/api.mjs')).href);
    const packaged = readPackagedLocales(root);
    for (const loc of packaged) {
      const rowsById = rowsByLocale.get(loc) ?? null;
      const rendered = renderPrivacyPage(root, render, loc, {
        englishDoc,
        privacyLocales,
        prefixed: true,
        rowsById,
      });
      const checkDoc = parsePrivacyHtml(rendered.html);
      if (JSON.stringify(checkDoc.anchors) !== JSON.stringify(englishDoc.anchors)) {
        throw new Error(`${loc}: rendered anchors disagree with English`);
      }
      if (JSON.stringify(checkDoc.datedRows) !== JSON.stringify(englishDoc.datedRows)) {
        throw new Error(`${loc}: rendered dated rows disagree with English`);
      }
    }
    const staleLocales = Object.entries(localeReports)
      .filter(([, info]) => info.state === 'stale')
      .map(([loc, info]) => `${loc}(missing=${info.fallback_missing},changed=${info.fallback_changed})`);
    const staleNote = staleLocales.length ? ` [fallback: ${staleLocales.join(', ')}]` : '';
    console.log(
      `ok privacy: ${englishDoc.blocks.length} blocks, ${englishDoc.anchors.length} anchors, ` +
        `${privacyLocales.length - 1} translated locale(s)${staleNote}`
    );
    return 0;
  }

  if (cmd === 'verify') {
    const pagePath = flagVal(rest, '--page');
    const urlOrigin = flagVal(rest, '--url');
    const bare = rest.includes('--bare');
    const positionals = [];
    for (let i = 0; i < rest.length; i += 1) {
      if (rest[i] === '--page' || rest[i] === '--url') { i += 1; continue; }
      if (rest[i] === '--bare') continue;
      positionals.push(rest[i]);
    }
    const [locale, filePath, ...extra] = positionals;
    if (!locale || !filePath || extra.length) {
      throw new Error('Usage: node bin/privacy-i18n.mjs verify <locale> <file.jsonl> [--page <file.html>] [--bare] [--url <origin>]');
    }
    if (pagePath && urlOrigin) {
      throw new Error('Pass either --page or --url, not both');
    }
    const packaged = readPackagedLocales(root);
    if (locale === SOURCE_LOCALE || !packaged.includes(locale)) {
      throw new Error(`Not a packaged translated language: ${locale}`);
    }
    const englishDoc = parsePrivacyHtml(readFileSync(join(root, PRIVACY_HTML), 'utf8'));
    const deliveredRows = parseJsonlFile(resolve(filePath));
    let errors;
    if (pagePath) {
      const html = readFileSync(resolve(pagePath), 'utf8');
      errors = verifyPrivacyHtml(html, locale, deliveredRows, englishDoc, { prefixed: !bare });
    } else {
      errors = await verifyLiveOrigin(root, urlOrigin ?? SITE_ORIGIN, locale, deliveredRows, englishDoc);
    }
    if (errors.length > 0) {
      for (const err of errors) console.error(err);
      return 1;
    }
    console.log(
      `ok verify ${locale}: ${englishDoc.blocks.length} blocks, ${englishDoc.anchors.length} anchors, ${englishDoc.datedRows.length} dated rows match`
    );
    return 0;
  }

  throw new Error(`Unknown command: ${cmd}\n\n${usage()}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const code = await runCli(process.argv.slice(2));
    if (code) process.exitCode = code;
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
