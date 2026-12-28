#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { FluentBundle, FluentResource } from '../i18n/generated/esm/vendor/fluent-bundle/index.js';
import { autonymFor, localeSlug } from './locale.mjs';
import { PAGE_ROUTES, buildPages, readPackagedLocales } from './render-pages.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const OPEN = '⟦';
const CLOSE = '⟧';
const VOWEL_MAP = new Map([
  ['a', 'áa'],
  ['e', 'ée'],
  ['i', 'íi'],
  ['o', 'óo'],
  ['u', 'úu'],
  ['A', 'ÁA'],
  ['E', 'ÉE'],
  ['I', 'ÍI'],
  ['O', 'ÓO'],
  ['U', 'ÚU'],
]);
const INLINE_MARKER_RE = /(\[\/?\d+\])/g;
const LETTER_RE = /\p{L}/u;
const ALPHA_RUN_RE = /\p{L}+/gu;
const PREFIXED_PASS_LOCALE = 'de';
const REQUIRED_FILES = [
  ...Object.keys(PAGE_ROUTES),
  'public/brands/brand.js',
  'public/contact/contact.js',
  'worker.js',
];

function parseArgs(argv) {
  const opts = { strict: false, json: false, outDir: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--strict') opts.strict = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--out-dir') {
      if (i + 1 >= argv.length) throw new Error('--out-dir requires a path');
      opts.outDir = resolve(argv[++i]);
    } else {
      throw new Error(`Unknown flag: ${arg}`);
    }
  }
  return opts;
}

function expandPseudo(text) {
  let out = '';
  for (const ch of text) {
    out += VOWEL_MAP.get(ch) ?? ch;
  }
  return out;
}

function bracketSegment(segment) {
  if (!LETTER_RE.test(segment)) return segment;
  const leading = /^\s*/.exec(segment)[0];
  const trailing = /\s*$/.exec(segment)[0];
  const core = segment.slice(leading.length, segment.length - trailing.length);
  if (!core || !LETTER_RE.test(core)) return segment;
  return `${leading}${OPEN}${expandPseudo(core)}${CLOSE}${trailing}`;
}

function transformTextNode(text) {
  return text
    .split(INLINE_MARKER_RE)
    .map((part, idx) => (idx % 2 === 1 ? part : bracketSegment(part)))
    .join('');
}

function transformPattern(pattern, stringLiterals) {
  if (typeof pattern === 'string') return transformTextNode(pattern);
  if (!Array.isArray(pattern)) return pattern;
  return pattern.map((el) => {
    if (typeof el === 'string') return transformTextNode(el);
    if (el && el.type === 'str') {
      stringLiterals.add(el.value);
      return el;
    }
    if (el && el.type === 'var') {
      return el;
    }
    if (el && el.type === 'select') {
      return {
        ...el,
        variants: el.variants.map((v) => ({
          ...v,
          value: transformPattern(v.value, stringLiterals),
        })),
      };
    }
    throw new Error(`Unsupported Fluent AST node in pseudo-locale transform: ${JSON.stringify(el)}`);
  });
}

function collectPatternStringLiterals(pattern, out = []) {
  if (!Array.isArray(pattern)) return out;
  for (const el of pattern) {
    if (el && el.type === 'str') out.push(el.value);
    else if (el && el.type === 'select') {
      for (const v of el.variants) collectPatternStringLiterals(v.value, out);
    }
  }
  return out;
}

function loadMessagesMetadata(root) {
  const apiSource = readFileSync(join(root, 'i18n/generated/esm/solpbc-org/api.mjs'), 'utf8');
  const match = /const MESSAGES = (\{[\s\S]*?\n\});/.exec(apiSource);
  if (!match) throw new Error('Could not locate MESSAGES table in api.mjs');
  return Function(`"use strict"; return (${match[1]});`)();
}

function createPseudoRenderer(root) {
  const ftl = readFileSync(join(root, 'i18n/generated/esm/solpbc-org/en-US.ftl'), 'utf8');
  const messages = loadMessagesMetadata(root);
  const resource = new FluentResource(ftl);
  const stringLiterals = new Set();
  const perKeyLiterals = new Map();

  for (const entry of resource.body) {
    perKeyLiterals.set(entry.id, collectPatternStringLiterals(entry.value));
    entry.value = transformPattern(entry.value, stringLiterals);
    for (const attr of Object.keys(entry.attributes)) {
      entry.attributes[attr] = transformPattern(entry.attributes[attr], stringLiterals);
    }
  }

  const bundle = new FluentBundle('en-US', { useIsolating: false });
  const errors = bundle.addResource(resource);
  if (errors.length > 0) throw new Error(`Pseudo-locale FTL errors: ${errors.join(', ')}`);

  function renderKey(key, fArgs = {}) {
    const msg = bundle.getMessage(key);
    if (!msg || !msg.value) throw new Error(`Pseudo-locale missing message key: ${key}`);
    const formatErrors = [];
    const out = bundle.formatPattern(msg.value, fArgs, formatErrors);
    if (formatErrors.length > 0) throw new Error(`Pseudo-locale format error for ${key}: ${formatErrors.join(', ')}`);
    return out;
  }

  function render(_locale, messageId, args = [], options = {}) {
    if (options.useIsolating !== undefined && typeof options.useIsolating !== 'boolean') {
      throw new Error('Expected boolean useIsolating');
    }
    const info = messages[messageId];
    if (!info) throw new Error(`Unknown message: ${messageId}`);
    if (info.formatIntent !== 'text' && info.formatIntent !== 'enum') {
      throw new Error(`Unsupported formatIntent "${info.formatIntent}" for ${messageId}`);
    }
    const declared = new Map(info.arguments.map((a) => [a.name, a]));
    const seen = new Set();
    const fArgs = {};
    let selectedVariant = info.enumDefault || null;
    for (const [k, v] of args) {
      if (seen.has(k)) throw new Error(`Duplicate argument: ${k}`);
      seen.add(k);
      if (!declared.has(k)) throw new Error(`Unknown argument: ${k}`);
      if (info.formatIntent === 'enum' && info.selectorVar === k) {
        selectedVariant = info.enumValues.includes(v) ? v : info.enumDefault;
      }
      fArgs[k] = v;
    }
    for (const k of declared.keys()) {
      if (!seen.has(k)) throw new Error(`Missing argument: ${k}`);
    }
    const targetKey = info.formatIntent === 'enum'
      ? (info.variantKeys[selectedVariant] || info.defaultKey)
      : info.resourceKey;
    return renderKey(targetKey, fArgs);
  }

  return { render, renderKey, messages, stringLiterals, perKeyLiterals };
}

export function stripBracketed(text) {
  let out = '';
  let depth = 0;
  for (const ch of text) {
    if (ch === OPEN) {
      depth += 1;
    } else if (ch === CLOSE) {
      if (depth === 0) throw new Error(`Unbalanced closing bracket in: ${text}`);
      depth -= 1;
    } else if (depth === 0) {
      out += ch;
    }
  }
  if (depth !== 0) throw new Error(`Unbalanced opening bracket in: ${text}`);
  return out;
}

function checkBalanced(text, where, failures) {
  let depth = 0;
  for (const ch of text) {
    if (ch === OPEN) {
      if (depth > 0) failures.push(`${where}: nested pseudo-locale opening bracket`);
      depth += 1;
    } else if (ch === CLOSE) {
      if (depth === 0) {
        failures.push(`${where}: unmatched closing bracket in ${JSON.stringify(text)}`);
        return false;
      }
      depth -= 1;
    }
  }
  if (depth !== 0) {
    failures.push(`${where}: unmatched opening bracket in ${JSON.stringify(text)}`);
    return false;
  }
  return true;
}

function decodeHTML(text) {
  const named = {
    amp: '&',
    lt: '<',
    gt: '>',
    quot: '"',
    apos: "'",
    nbsp: '\u00a0',
    mdash: '\u2014',
    ndash: '\u2013',
    rsquo: '\u2019',
    lsquo: '\u2018',
    rdquo: '\u201d',
    ldquo: '\u201c',
  };
  return text.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos|nbsp|mdash|ndash|rsquo|lsquo|rdquo|ldquo);/g, (_, entity) => {
    if (Object.hasOwn(named, entity)) return named[entity];
    if (entity.startsWith('#x')) return String.fromCodePoint(parseInt(entity.slice(2), 16));
    return String.fromCodePoint(parseInt(entity.slice(1), 10));
  });
}

function unescapeCSSString(quoted) {
  const inner = quoted.slice(1, -1);
  return inner.replace(/\\([0-9a-fA-F]{1,6}\s?|.)/g, (_, seq) => {
    if (/^[0-9a-fA-F]/.test(seq)) return String.fromCodePoint(parseInt(seq.trim(), 16));
    return seq;
  });
}

function parseAttributes(rawAttrs) {
  const attrs = [];
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(rawAttrs)) !== null) {
    const rawVal = m[2] ?? m[3] ?? m[4] ?? '';
    attrs.push({ name: m[1].toLowerCase(), value: decodeHTML(rawVal) });
  }
  return attrs;
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function scrubAllowToken(str, exact) {
  if (!exact || !str.includes(exact)) return str;
  if (/^[\p{L}\p{N}_-]+$/u.test(exact)) {
    return str.replace(new RegExp(`(?<![\\p{L}\\p{N}])${escapeRegExp(exact)}(?![\\p{L}\\p{N}])`, 'gu'), ' ');
  }
  return str.split(exact).join(' ');
}

function verifyExposed(text, where, allowlist, failures, options = {}) {
  if (!checkBalanced(text, where, failures)) return;
  let stripped = stripBracketed(text);
  if (options.allowHoneypotCompany) {
    stripped = stripped.replace(/\bcompany\b/g, ' ');
  }
  const activeAllow = options.autonyms ? [...allowlist, ...options.autonyms].sort((a, b) => b.length - a.length) : allowlist;
  for (const exact of activeAllow) {
    stripped = scrubAllowToken(stripped, exact);
  }
  const runs = stripped.match(ALPHA_RUN_RE);
  if (runs && runs.length > 0) {
    failures.push(`${where}: unbracketed alphabetic run(s) ${JSON.stringify(runs)} in ${JSON.stringify(text)}`);
  }
}

function buildAllowlists(packagedLocales, stringLiterals) {
  const autonyms = [...new Set(packagedLocales.map((loc) => autonymFor(loc)))].sort((a, b) => b.length - a.length);
  const literalSet = new Set();
  for (const lit of stringLiterals) {
    if (LETTER_RE.test(lit)) literalSet.add(lit);
  }
  const literals = [...literalSet].sort((a, b) => b.length - a.length);
  return { literals, autonyms };
}

function auditHTML(html, routeName, allowlists, failures) {
  const stats = { textNodes: 0, attrs: 0, inertScripts: 0, styleContents: 0 };
  const tokenRe = /<!--[\s\S]*?-->|<!doctype[^>]*>|<\/([a-zA-Z][a-zA-Z0-9:-]*)\s*>|<([a-zA-Z][a-zA-Z0-9:-]*)(\s[^>]*?)?(\/?)>|([^<]+)/gi;
  const skipTags = new Set(['script', 'style', 'template']);
  const stack = [];
  let currentStyle = null;
  let currentInertScript = null;
  let m;

  while ((m = tokenRe.exec(html)) !== null) {
    const [raw, closeTag, openTag, rawAttrs = '', selfClose, text] = m;
    if (raw.startsWith('<!--') || /^<!doctype\b/i.test(raw)) continue;

    if (closeTag) {
      const lower = closeTag.toLowerCase();
      if (lower === 'style' && currentStyle !== null) {
        const contentRe = /content\s*:\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g;
        let cm;
        while ((cm = contentRe.exec(currentStyle)) !== null) {
          const decoded = unescapeCSSString(cm[1]);
          if (LETTER_RE.test(decoded)) {
            stats.styleContents += 1;
            verifyExposed(decoded, `${routeName} <style> content`, allowlists.literals, failures);
          }
        }
        currentStyle = null;
      }
      if (lower === 'script' && currentInertScript !== null) {
        for (const attrMatch of currentInertScript.body.matchAll(/\baria-label="([^"]*)"/gi)) {
          stats.attrs += 1;
          verifyExposed(decodeHTML(attrMatch[1]), `${routeName} <script#${currentInertScript.id}>[aria-label]`, allowlists.literals, failures);
        }
        for (const titleMatch of currentInertScript.body.matchAll(/<title>([\s\S]*?)<\/title>/gi)) {
          stats.textNodes += 1;
          verifyExposed(decodeHTML(titleMatch[1]), `${routeName} <script#${currentInertScript.id}><title>`, allowlists.literals, failures);
        }
        currentInertScript = null;
      }
      while (stack.length > 0) {
        const popped = stack.pop();
        if (popped.tag === lower) break;
      }
      continue;
    }

    if (openTag) {
      const lower = openTag.toLowerCase();
      const attrs = parseAttributes(rawAttrs);
      const attrMap = Object.fromEntries(attrs.map((a) => [a.name, a.value]));
      const insideSkip = stack.some((s) => skipTags.has(s.tag));

      if (!insideSkip) {
        if (lower === 'style') currentStyle = '';
        if (lower === 'script' && attrMap.type === 'text/plain') {
          stats.inertScripts += 1;
          currentInertScript = { id: attrMap.id ?? 'anon', body: '' };
        }
        for (const attr of attrs) {
          if (attr.name === 'placeholder' || attr.name === 'aria-label' || attr.name === 'title' || attr.name === 'alt') {
            stats.attrs += 1;
            verifyExposed(attr.value, `${routeName} <${lower}>[${attr.name}]`, allowlists.literals, failures, {
              autonyms: stack.some((s) => s.inLangPicker) ? allowlists.autonyms : null,
            });
          }
        }
        if (
          lower === 'input'
          && ['submit', 'button'].includes((attrMap.type ?? '').toLowerCase())
          && attrMap.value
        ) {
          stats.attrs += 1;
          verifyExposed(attrMap.value, `${routeName} <input type="${attrMap.type}">[value]`, allowlists.literals, failures);
        }
        if (lower === 'meta' && attrMap.content) {
          const metaName = (attrMap.name ?? '').toLowerCase();
          const metaProp = (attrMap.property ?? '').toLowerCase();
          if (metaName === 'description') {
            stats.attrs += 1;
            verifyExposed(attrMap.content, `${routeName} <meta name="description">[content]`, allowlists.literals, failures);
          } else if (['og:title', 'og:description', 'og:site_name'].includes(metaProp)) {
            stats.attrs += 1;
            verifyExposed(attrMap.content, `${routeName} <meta property="${metaProp}">[content]`, allowlists.literals, failures);
          }
        }
      } else if (currentInertScript !== null) {
        currentInertScript.body += raw;
      }

      const isVoid = Boolean(selfClose) || new Set([
        'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
      ]).has(lower);
      if (!isVoid) {
        const classes = (attrMap.class ?? '').split(/\s+/);
        stack.push({
          tag: lower,
          forAttr: attrMap.for ?? '',
          inHoneypot: stack.some((s) => s.inHoneypot) || classes.includes('honeypot'),
          inLangPicker: stack.some((s) => s.inLangPicker) || (lower === 'details' && classes.includes('lang-picker')),
        });
      }
      continue;
    }

    if (text !== undefined) {
      if (currentStyle !== null) {
        currentStyle += text;
        continue;
      }
      if (currentInertScript !== null) {
        currentInertScript.body += text;
        continue;
      }
      const insideSkip = stack.some((s) => skipTags.has(s.tag));
      if (insideSkip) continue;
      const decoded = decodeHTML(text);
      if (!decoded.trim()) continue;
      stats.textNodes += 1;
      const top = stack[stack.length - 1];
      const inTitle = stack.some((s) => s.tag === 'title');
      const inLangPicker = stack.some((s) => s.inLangPicker);
      const allowHoneypotCompany = Boolean(top && top.tag === 'label' && top.forAttr === 'company' && top.inHoneypot);
      const label = inTitle ? `${routeName} <title>` : `${routeName} <${top ? top.tag : 'root'}>`;
      verifyExposed(decoded, label, allowlists.literals, failures, {
        allowHoneypotCompany,
        autonyms: inLangPicker ? allowlists.autonyms : null,
      });
    }
  }

  return stats;
}

function auditCatalogAndSyntheticArgs(pseudo, failures) {
  let checkedVariants = 0;
  let checkedLiterals = 0;
  let checkedSyntheticArgs = 0;

  for (const [id, info] of Object.entries(pseudo.messages)) {
    const keys = info.formatIntent === 'enum'
      ? Object.entries(info.variantKeys).map(([variant, key]) => ({ variant, key }))
      : [{ variant: null, key: info.resourceKey }];

    for (const { variant, key } of keys) {
      checkedVariants += 1;
      const args = info.arguments.map((spec, idx) => {
        if (info.formatIntent === 'enum' && info.selectorVar === spec.name) {
          return [spec.name, variant];
        }
        return [spec.name, `XZARG${idx}TOKEN`];
      });
      const rendered = pseudo.render('en-US', id, args, { useIsolating: false });
      const where = variant ? `${id}[${variant}]` : id;
      if (!checkBalanced(rendered, where, failures)) continue;
      const stripped = stripBracketed(rendered);

      for (const [k, v] of args) {
        if (info.formatIntent === 'enum' && info.selectorVar === k) continue;
        checkedSyntheticArgs += 1;
        if (!stripped.includes(v)) {
          failures.push(`${where}: synthetic arg ${k}=${v} was mutated or bracketed in ${JSON.stringify(rendered)}`);
        }
      }

      for (const lit of pseudo.perKeyLiterals.get(key) ?? []) {
        checkedLiterals += 1;
        if (!stripped.includes(lit)) {
          failures.push(`${where}: StringLiteral ${JSON.stringify(lit)} was mutated or bracketed in ${JSON.stringify(rendered)}`);
        }
      }

      // Ensure static alphabetic text in EVERY variant (including unrendered variants) is bracketed.
      let residual = stripped.replace(INLINE_MARKER_RE, ' ');
      for (const [k, v] of args) {
        if (info.formatIntent === 'enum' && info.selectorVar === k) continue;
        residual = residual.split(v).join(' ');
      }
      for (const lit of [...(pseudo.perKeyLiterals.get(key) ?? [])].sort((a, b) => b.length - a.length)) {
        residual = scrubAllowToken(residual, lit);
      }
      const unbracketed = residual.match(ALPHA_RUN_RE);
      if (unbracketed && unbracketed.length > 0) {
        failures.push(`${where}: unbracketed static alphabetic run(s) ${JSON.stringify(unbracketed)} in ${JSON.stringify(rendered)}`);
      }
    }
  }

  return { checkedVariants, checkedLiterals, checkedSyntheticArgs };
}

function auditBrandsCSS(brandsHTML, pseudo, failures) {
  for (const state of ['done', 'manual']) {
    const expected = pseudo.render('en-US', 'solpbc.site.brands.copy', [['state', state]], { useIsolating: false });
    const re = new RegExp(`\\.swatch\\s+\\.chip\\[data-state="${state}"\\]::after\\s*\\{[^}]*content:\\s*("(?:\\\\.|[^"\\\\])*")`);
    const match = re.exec(brandsHTML);
    if (!match) {
      failures.push(`public/brands/index.html: missing .swatch .chip[data-state="${state}"]::after content rule`);
      continue;
    }
    const actual = unescapeCSSString(match[1]);
    if (actual !== expected || !actual.includes(OPEN) || !actual.includes(CLOSE)) {
      failures.push(`public/brands/index.html: .swatch .chip[data-state="${state}"]::after content mismatch (${JSON.stringify(actual)} vs ${JSON.stringify(expected)})`);
    }
    checkBalanced(actual, `brands.css[data-state=${state}]`, failures);
  }
}

function makeFakeElement(id = '', extra = {}) {
  return {
    id,
    textContent: '',
    value: '',
    hidden: false,
    disabled: false,
    offsetParent: {},
    classList: {
      _set: new Set(extra.classes ?? []),
      add(c) { this._set.add(c); },
      contains(c) { return this._set.has(c); },
    },
    attributes: { ...(extra.attrs ?? {}) },
    listeners: {},
    addEventListener(type, fn) { this.listeners[type] = fn; },
    hasAttribute(name) { return Object.hasOwn(this.attributes, name); },
    getAttribute(name) { return Object.hasOwn(this.attributes, name) ? this.attributes[name] : null; },
    setAttribute(name, val) { this.attributes[name] = String(val); },
    removeAttribute(name) { delete this.attributes[name]; },
    querySelector(sel) { return extra.queryMap?.[sel] ?? null; },
    querySelectorAll() { return []; },
    closest(sel) { return extra.closestMap?.[sel] ?? null; },
  };
}

async function flushMicrotasks() {
  for (let i = 0; i < 6; i += 1) await Promise.resolve();
}

async function runContactStateCheck(contactJS, pseudo, failures) {
  const expected = {
    generic: pseudo.render('en-US', 'solpbc.site.contact.thatdidntsendpleasetryagainor', [], { useIsolating: false }),
    verification: pseudo.render('en-US', 'solpbc.site.contact.checkthatyourehumandidntgo', [], { useIsolating: false }),
    rateLimited: pseudo.render('en-US', 'solpbc.site.contact.lotmessagescameherejustnowpleasewait', [], { useIsolating: false }),
    sending: pseudo.render('en-US', 'solpbc.site.contact.send', [['state', 'sending']], { useIsolating: false }),
    idle: pseudo.render('en-US', 'solpbc.site.contact.send', [['state', 'idle']], { useIsolating: false }),
  };

  async function mount(search, fetchImpl, opts = {}) {
    const btn = makeFakeElement('submit', { classes: ['submit-btn'] });
    btn.textContent = expected.idle;
    const turnstileInput = opts.omitTurnstileInput ? null : makeFakeElement('turnstile');
    if (turnstileInput) turnstileInput.value = 'tok';
    const form = makeFakeElement('contact-form', {
      queryMap: {
        '.submit-btn': btn,
        '[name="cf-turnstile-response"]': turnstileInput,
      },
    });
    const errorEl = makeFakeElement('error-message');
    errorEl.hidden = true;
    const successEl = makeFakeElement('success-state');
    successEl.hidden = true;
    const fields = {
      'contact-form': form,
      'error-message': errorEl,
      'success-state': successEl,
      name: makeFakeElement('name'),
      email: makeFakeElement('email'),
      message: makeFakeElement('message'),
      company: makeFakeElement('company'),
    };
    let turnstileResets = 0;
    const ctx = {
      URLSearchParams,
      window: {
        location: { search },
        ...(opts.omitTurnstileApi ? {} : { turnstile: { reset() { turnstileResets += 1; } } }),
      },
      document: {
        getElementById(id) { return fields[id] ?? null; },
      },
      fetch: fetchImpl,
    };
    vm.runInNewContext(contactJS, ctx, { filename: 'contact.js' });
    return { form, errorEl, successEl, btn, getTurnstileResets: () => turnstileResets };
  }

  const cases = [];

  // ?error=1 fallback redirect
  const qErr = await mount('?error=1', () => Promise.reject(new Error('unexpected fetch')));
  cases.push(['query-error', qErr.errorEl.hidden === false && qErr.errorEl.textContent === expected.generic]);

  // Real worker.js error strings + empty/false payloads must never leak raw to DOM
  for (const [label, payload, want] of [
    ['worker-valid-email', { ok: false, error: 'valid email is required' }, expected.generic],
    ['worker-message-required', { ok: false, error: 'message is required' }, expected.generic],
    ['worker-invalid-body', { ok: false, error: 'invalid request body' }, expected.generic],
    ['worker-submission-rejected', { ok: false, error: 'submission rejected' }, expected.generic],
    ['worker-internal-error', { ok: false, error: 'internal error' }, expected.generic],
    ['worker-empty-json', {}, expected.generic],
    ['worker-ok-false-bare', { ok: false }, expected.generic],
    ['verification-failed', { ok: false, error: 'verification failed' }, expected.verification],
    ['rate-limited', { ok: false, error: 'too many requests' }, expected.rateLimited],
  ]) {
    const s = await mount('', () => Promise.resolve({ json: () => Promise.resolve(payload) }));
    s.form.listeners.submit({ preventDefault() {} });
    const sawSending = s.btn.disabled === true && s.btn.textContent === expected.sending;
    await flushMicrotasks();
    const ok = sawSending
      && s.errorEl.hidden === false
      && s.errorEl.textContent === want
      && (!payload.error || !s.errorEl.textContent.includes(payload.error))
      && s.btn.disabled === false
      && s.btn.textContent === expected.idle
      && s.getTurnstileResets() === 1;
    cases.push([label, ok]);
  }

  // Non-JSON response body + missing turnstile input / global API
  const badJson = await mount(
    '',
    () => Promise.resolve({ json: () => Promise.reject(new SyntaxError('not json')) }),
    { omitTurnstileInput: true, omitTurnstileApi: true },
  );
  badJson.form.listeners.submit({ preventDefault() {} });
  await flushMicrotasks();
  cases.push([
    'non-json-no-turnstile',
    badJson.errorEl.hidden === false
      && badJson.errorEl.textContent === expected.generic
      && badJson.btn.disabled === false
      && badJson.btn.textContent === expected.idle
      && badJson.getTurnstileResets() === 0,
  ]);

  // Network / fetch failure
  const net = await mount('', () => Promise.reject(new Error('offline')));
  net.form.listeners.submit({ preventDefault() {} });
  await flushMicrotasks();
  cases.push([
    'network-error',
    net.errorEl.hidden === false && net.errorEl.textContent === expected.generic && net.btn.disabled === false && net.btn.textContent === expected.idle,
  ]);

  // { ok: true } inline #success-state
  const okCase = await mount('', () => Promise.resolve({ json: () => Promise.resolve({ ok: true }) }));
  okCase.form.listeners.submit({ preventDefault() {} });
  await flushMicrotasks();
  cases.push([
    'success-inline',
    okCase.form.hidden === true && okCase.successEl.hidden === false && okCase.errorEl.hidden === true,
  ]);

  for (const [name, passed] of cases) {
    if (!passed) failures.push(`contact.js state check failed: ${name}`);
  }
  return cases.map(([name]) => name);
}

async function runBrandStateCheck(brandJS, pseudo, failures) {
  const expectedDone = pseudo.render('en-US', 'solpbc.site.brands.copysvg', [['state', 'done']], { useIsolating: false });
  const expectedManual = pseudo.render('en-US', 'solpbc.site.brands.copysvg', [['state', 'manual']], { useIsolating: false });
  const expectedFailed = pseudo.render('en-US', 'solpbc.site.brands.copyfailed', [], { useIsolating: false });
  const expectedDownload = pseudo.render('en-US', 'solpbc.site.brands.download', [], { useIsolating: false });

  async function mount(writeTextImpl) {
    const live = makeFakeElement('copy-live');
    const hex = makeFakeElement('hex-1');
    hex.textContent = '#06D6A0';
    const swatch = makeFakeElement('swatch-1', { queryMap: { '.hex': hex } });
    const chip = makeFakeElement('chip-1', {
      classes: ['chip'],
      attrs: { 'data-copy-text': '#06D6A0' },
      closestMap: { '.swatch': swatch },
    });
    const orphanChip = makeFakeElement('chip-orphan', {
      classes: ['chip'],
      attrs: { 'data-copy-text': '#FFFFFF' },
    });
    const copyVal = makeFakeElement('copy-val-1');
    copyVal.textContent = 'open source is social';
    const copyRowSrc = makeFakeElement('sl-vit-tag', {
      queryMap: { '.copy-val': copyVal },
    });
    copyRowSrc.textContent = 'taglineopen source is social';
    copyRowSrc.cloneNode = () => ({
      textContent: 'open source is social',
      querySelectorAll() { return [{ remove() {} }]; },
    });
    const rowBtn = makeFakeElement('btn-row', {
      classes: ['copy-btn'],
      attrs: { 'data-copy-from': '#sl-vit-tag', 'data-skip': '.kind' },
    });
    rowBtn.textContent = 'copy';

    const constSrc = makeFakeElement('vit-mark-const');
    constSrc.textContent = "const VIT_MARK = 'v\u0307';";
    const constBtn = makeFakeElement('btn-const', {
      classes: ['copy-btn'],
      attrs: { 'data-copy-text-const': '', 'data-copy-from': '#vit-mark-const' },
    });
    constBtn.textContent = 'copy constant';

    const hiddenSvg = makeFakeElement('s-badge');
    hiddenSvg.offsetParent = null;
    hiddenSvg.textContent = '<svg/>';
    let dlFocused = false;
    const dlLink = { focus() { dlFocused = true; } };
    const dlBox = makeFakeElement('dl-box', { queryMap: { 'a[download]': dlLink } });
    const svgBtn = makeFakeElement('btn-svg', {
      classes: ['copy-btn'],
      attrs: { 'data-copy-from': '#s-badge' },
      closestMap: { '.dl': dlBox },
    });
    svgBtn.textContent = 'copy svg';

    let selectedNode = null;
    let lastCopied = null;
    let nextTimer = 1;
    const timers = new Map();
    const wrappedWrite = writeTextImpl
      ? (txt) => { lastCopied = txt; return writeTextImpl(txt); }
      : null;
    const ctx = {
      setTimeout: (fn) => { const id = nextTimer++; timers.set(id, fn); return id; },
      clearTimeout: (id) => { timers.delete(id); },
      navigator: wrappedWrite ? { clipboard: { writeText: wrappedWrite } } : {},
      window: {
        getSelection() {
          return {
            removeAllRanges() { selectedNode = null; },
            addRange(r) { selectedNode = r.node; },
          };
        },
      },
      document: {
        documentElement: { classList: makeFakeElement().classList },
        getElementById(id) { return id === 'copy-live' ? live : null; },
        querySelectorAll(sel) {
          return sel === '.copy-btn, .swatch .chip'
            ? [rowBtn, constBtn, svgBtn, chip, orphanChip]
            : [];
        },
        querySelector(sel) {
          if (sel === '#sl-vit-tag') return copyRowSrc;
          if (sel === '#vit-mark-const') return constSrc;
          if (sel === '#s-badge') return hiddenSvg;
          return null;
        },
        createRange() { return { node: null, selectNodeContents(n) { this.node = n; } }; },
      },
    };
    vm.runInNewContext(brandJS, ctx, { filename: 'brand.js' });
    const flushTimers = () => {
      for (const [id, fn] of [...timers.entries()]) {
        timers.delete(id);
        fn();
      }
    };
    return {
      live,
      hex,
      copyVal,
      constSrc,
      chip,
      orphanChip,
      rowBtn,
      constBtn,
      svgBtn,
      flushTimers,
      getSelected: () => selectedNode,
      getLastCopied: () => lastCopied,
      wasDlFocused: () => dlFocused,
    };
  }

  const okState = await mount(() => Promise.resolve());
  okState.chip.listeners.click();
  await flushMicrotasks();
  if (okState.chip.getAttribute('data-state') !== 'done' || okState.live.textContent !== expectedDone) {
    failures.push('brand.js state check failed: swatch-done');
  }
  okState.rowBtn.listeners.click();
  await flushMicrotasks();
  if (
    okState.rowBtn.getAttribute('data-state') !== 'done'
    || okState.rowBtn.textContent !== expectedDone
    || okState.getLastCopied() !== 'open source is social'
  ) {
    failures.push('brand.js state check failed: copy-btn-done');
  }
  okState.flushTimers();
  if (okState.rowBtn.textContent !== 'copy' || okState.rowBtn.getAttribute('data-state') !== null) {
    failures.push('brand.js state check failed: hold-timer-reset');
  }
  okState.constBtn.listeners.click();
  await flushMicrotasks();
  if (okState.getLastCopied() !== "const VIT_MARK = 'v\u0307';") {
    failures.push('brand.js state check failed: copy-text-const');
  }

  const failState = await mount(() => Promise.reject(new Error('denied')));
  failState.chip.listeners.click();
  await flushMicrotasks();
  if (
    failState.chip.getAttribute('data-state') !== 'manual'
    || failState.live.textContent !== expectedFailed
    || failState.getSelected() !== failState.hex
  ) {
    failures.push('brand.js state check failed: swatch-manual');
  }
  failState.rowBtn.listeners.click();
  await flushMicrotasks();
  if (
    failState.rowBtn.textContent !== expectedManual
    || failState.rowBtn.getAttribute('data-state') !== 'manual'
    || failState.getSelected() !== failState.copyVal
  ) {
    failures.push('brand.js state check failed: copyrow-manual-excludes-kind');
  }
  failState.svgBtn.listeners.click();
  await flushMicrotasks();
  if (
    failState.svgBtn.textContent !== expectedDownload
    || failState.svgBtn.getAttribute('data-state') !== 'manual'
    || failState.live.textContent !== expectedDownload
    || !failState.wasDlFocused()
  ) {
    failures.push('brand.js state check failed: hidden-svg-download-fallback');
  }
  failState.orphanChip.listeners.click();
  await flushMicrotasks();
  if (failState.orphanChip.getAttribute('data-state') !== 'manual') {
    failures.push('brand.js state check failed: orphan-chip-safe');
  }

  // Missing navigator.clipboard API fallback path
  const noClip = await mount(null);
  noClip.constBtn.listeners.click();
  if (
    noClip.constBtn.textContent !== expectedManual
    || noClip.constBtn.getAttribute('data-state') !== 'manual'
    || noClip.getSelected() !== noClip.constSrc
  ) {
    failures.push('brand.js state check failed: no-clipboard-api');
  }
  return [
    'swatch-done',
    'copy-btn-done',
    'hold-timer-reset',
    'copy-text-const',
    'swatch-manual',
    'copyrow-manual-excludes-kind',
    'hidden-svg-download-fallback',
    'orphan-chip-safe',
    'no-clipboard-api',
  ];
}

function writeOutDir(outDir, barePages, prefixedPages, prefixedLocale) {
  if (outDir === ROOT || outDir.startsWith(`${ROOT}/`)) {
    throw new Error(`Refusing to write pseudo-locale output inside repository root: ${outDir}`);
  }
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });
  const slug = localeSlug(prefixedLocale);
  for (const [name, content] of barePages) {
    if (!name.startsWith('public/')) continue;
    const dest = join(outDir, 'bare', name.slice('public/'.length));
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, content);
  }
  for (const [name, content] of prefixedPages) {
    if (!name.startsWith('public/')) continue;
    const dest = join(outDir, slug, name.slice('public/'.length));
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, content);
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const packagedLocales = readPackagedLocales(ROOT);
  const pseudo = createPseudoRenderer(ROOT);
  const failures = [];

  const catalogStats = auditCatalogAndSyntheticArgs(pseudo, failures);
  const allowlists = buildAllowlists(packagedLocales, pseudo.stringLiterals);

  const barePages = buildPages(ROOT, pseudo.render, 'en-US', { packagedLocales, privacyLocales: ['en-US'], prefixed: false });
  const prefixedPages = buildPages(ROOT, pseudo.render, PREFIXED_PASS_LOCALE, { packagedLocales, privacyLocales: ['en-US'], prefixed: true });

  for (const [passName, pages] of [['bare en-US', barePages], [`prefixed ${PREFIXED_PASS_LOCALE}`, prefixedPages]]) {
    for (const file of REQUIRED_FILES) {
      if (!pages.has(file)) failures.push(`${passName}: skipped required output ${file}`);
    }
  }

  const passStats = {};
  for (const [passName, pages] of [['bare', barePages], ['prefixed', prefixedPages]]) {
    const totals = { routes: 0, textNodes: 0, attrs: 0, inertScripts: 0, styleContents: 0 };
    for (const routeName of Object.keys(PAGE_ROUTES)) {
      const html = pages.get(routeName);
      if (!html) continue;
      totals.routes += 1;
      const st = auditHTML(html, `${passName}:${routeName}`, allowlists, failures);
      totals.textNodes += st.textNodes;
      totals.attrs += st.attrs;
      totals.inertScripts += st.inertScripts;
      totals.styleContents += st.styleContents;
    }
    passStats[passName] = totals;
  }

  // Prefixed non-en-US conditional chrome verification
  const expectedNotice = pseudo.render(PREFIXED_PASS_LOCALE, 'solpbc.site.chrome.english.notice', [], { useIsolating: false });
  const expectedBrowser = pseudo.render(PREFIXED_PASS_LOCALE, 'solpbc.site.chrome.language.browser', [], { useIsolating: false });
  const expectedCurrentPrefix = pseudo.render(
    PREFIXED_PASS_LOCALE,
    'solpbc.site.chrome.language.current',
    [['language', 'XZLANG']],
    { useIsolating: false }
  ).replace('XZLANG', autonymFor(PREFIXED_PASS_LOCALE));

  for (const routeName of ['public/index.html', 'public/brands/index.html', 'public/contact/index.html', 'public/contact/thanks/index.html']) {
    const html = prefixedPages.get(routeName) ?? '';
    if (!html.includes(expectedNotice)) failures.push(`prefixed:${routeName}: missing pseudo-locale english.notice`);
    if (!html.includes(expectedBrowser)) failures.push(`prefixed:${routeName}: missing pseudo-locale language.browser`);
    if (!html.includes(expectedCurrentPrefix)) failures.push(`prefixed:${routeName}: missing pseudo-locale language.current`);
  }
  const prefixed404 = prefixedPages.get('public/404.html') ?? '';
  if (prefixed404.includes('english-notice')) failures.push('prefixed:public/404.html: unexpected english-notice');
  if (!prefixed404.includes(expectedBrowser)) failures.push('prefixed:public/404.html: missing pseudo-locale language.browser');

  auditBrandsCSS(barePages.get('public/brands/index.html') ?? '', pseudo, failures);
  auditBrandsCSS(prefixedPages.get('public/brands/index.html') ?? '', pseudo, failures);

  const contactStates = await runContactStateCheck(barePages.get('public/contact/contact.js') ?? '', pseudo, failures);
  const brandStates = await runBrandStateCheck(barePages.get('public/brands/brand.js') ?? '', pseudo, failures);

  // Enforce coverage floors so a skipped or truncated run cannot exit 0.
  assert.equal(catalogStats.checkedVariants, 248, 'Expected 248 catalog variants');
  assert.ok(catalogStats.checkedLiterals >= 29, `Expected >=29 StringLiterals, got ${catalogStats.checkedLiterals}`);
  assert.ok(catalogStats.checkedSyntheticArgs >= 2, `Expected >=2 synthetic args, got ${catalogStats.checkedSyntheticArgs}`);
  assert.equal(passStats.bare.routes, 5, 'Expected 5 bare routes');
  assert.equal(passStats.prefixed.routes, 5, 'Expected 5 prefixed routes');
  assert.ok(passStats.bare.textNodes >= 450, `Expected >=450 bare text nodes, got ${passStats.bare.textNodes}`);
  assert.ok(passStats.bare.attrs >= 60, `Expected >=60 bare attrs (incl. OG + SVG islands), got ${passStats.bare.attrs}`);
  assert.ok(passStats.bare.styleContents >= 2, `Expected >=2 CSS content declarations, got ${passStats.bare.styleContents}`);
  assert.equal(contactStates.length, 13, 'Expected 13 contact.js states');
  assert.equal(brandStates.length, 9, 'Expected 9 brand.js states');

  if (opts.outDir) {
    writeOutDir(opts.outDir, barePages, prefixedPages, PREFIXED_PASS_LOCALE);
  }

  const summary = {
    ok: failures.length === 0,
    passes: {
      bare: passStats.bare,
      prefixed: { locale: PREFIXED_PASS_LOCALE, ...passStats.prefixed },
    },
    catalog: catalogStats,
    allowlistCount: allowlists.literals.length,
    autonymCount: allowlists.autonyms.length,
    states: { contact: contactStates, brand: brandStates },
    outDir: opts.outDir,
    failures,
  };

  if (opts.json) {
    console.log(JSON.stringify(summary, null, 2));
  } else if (failures.length === 0) {
    console.log(
      `ok pseudo-locale (${catalogStats.checkedVariants} variants, ${catalogStats.checkedLiterals} string literals, `
      + `${catalogStats.checkedSyntheticArgs} synthetic args, `
      + `bare ${passStats.bare.routes} routes/${passStats.bare.textNodes} text/${passStats.bare.attrs} attrs, `
      + `prefixed:${PREFIXED_PASS_LOCALE} ${passStats.prefixed.routes} routes/${passStats.prefixed.textNodes} text/${passStats.prefixed.attrs} attrs, `
      + `contact ${contactStates.length} states, brand ${brandStates.length} states)`
    );
  } else {
    console.error(`FAIL pseudo-locale: ${failures.length} failure(s)`);
    for (const f of failures) console.error(`  - ${f}`);
  }

  if (opts.strict && failures.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
