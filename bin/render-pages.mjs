// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import {
  SOURCE_LOCALE,
  autonymFor,
  dirFor,
  hreflangFor,
  htmlLang,
  localeSlug,
  orderedLocales,
} from './locale.mjs';

const SITE_ORIGIN = 'https://solpbc.org';

export const PAGE_ROUTES = {
  'public/index.html': {
    barePath: '/',
    canonicalPath: '/',
    indexable: true,
    align: 'center',
    theme: 'paper',
    pickerTarget: '/',
  },
  'public/brands/index.html': {
    barePath: '/brands/',
    canonicalPath: '/brands/',
    indexable: true,
    align: 'center',
    theme: 'brands',
    pickerTarget: '/brands/',
  },
  'public/contact/index.html': {
    barePath: '/contact',
    canonicalPath: '/contact',
    indexable: true,
    align: 'left',
    theme: 'paper',
    pickerTarget: '/contact',
  },
  'public/contact/thanks/index.html': {
    barePath: '/contact/thanks',
    canonicalPath: '/contact/thanks',
    indexable: false,
    align: 'left',
    theme: 'paper',
    pickerTarget: '/contact/thanks',
  },
  'public/404.html': {
    barePath: '/404',
    canonicalPath: null,
    indexable: false,
    align: 'center',
    theme: 'paper',
    pickerTarget: '/',
  },
};

const LOCALIZED_LINK_TARGETS = new Map([
  ['/', '/'],
  ['/brands', '/brands/'],
  ['/brands/', '/brands/'],
  ['/contact', '/contact'],
  ['/contact/', '/contact'],
  ['/contact/thanks', '/contact/thanks'],
  ['/contact/thanks/', '/contact/thanks'],
  ['/privacy', '/privacy'],
  ['/privacy/', '/privacy'],
  ['https://solpbc.org', '/'],
  ['https://solpbc.org/', '/'],
  ['https://solpbc.org/contact', '/contact'],
  ['https://solpbc.org/privacy', '/privacy'],
]);

const RELATIVE_ROOT_LINKS = new Map([
  ['20261537456.pdf', '/20261537456.pdf'],
  ['20261003269.pdf', '/20261003269.pdf'],
]);

export function escapeHTML(text) {
  return text.replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));
}

export function cssString(text) {
  return '"' + text.replace(/["\\\x00-\x1f\x7f<]/g, (ch) => `\\${ch.codePointAt(0).toString(16)} `) + '"';
}

// Catalog text can move a numbered pair, but can supply no tag or attribute.
// Only template-owned a/span/strong elements enter the output as HTML.
export function inlineHTML(text, slots = [], markup = true) {
  for (const slot of slots) {
    const tag = /^<(a|span|strong)(?:\s[^<>]*)?>$/.exec(slot.open);
    if (!tag || slot.close !== `</${tag[1]}>`) throw new Error('Invalid inline template element');
  }
  const stack = [], used = new Set();
  let last = 0, out = '';
  for (const m of text.matchAll(/\[(\/?)(\d+)\]/g)) {
    out += escapeHTML(text.substring(last, m.index));
    const n = Number(m[2]), slot = slots[n - 1];
    if (!slot) throw new Error(`Unknown inline marker ${m[0]}`);
    if (m[1]) {
      if (stack.pop() !== n) throw new Error(`Unbalanced inline marker ${m[0]}`);
      if (markup) out += slot.close;
    } else {
      if (used.has(n)) throw new Error(`Repeated inline marker ${m[0]}`);
      used.add(n); stack.push(n); if (markup) out += slot.open;
    }
    last = m.index + m[0].length;
  }
  if (stack.length || used.size !== slots.length) throw new Error('Missing inline marker');
  return out + escapeHTML(text.substring(last));
}

export function readPackagedLocales(root) {
  const config = JSON.parse(readFileSync(join(root, 'i18n/compiler.json'), 'utf8'));
  return orderedLocales(config.locales);
}

export function readPrivacyLocales(root) {
  const manifestPath = join(root, 'i18n/privacy/locales.mjs');
  const source = readFileSync(manifestPath, 'utf8');
  const match = /^export const PRIVACY_LOCALES = (\[[\s\S]*?\]);$/m.exec(source);
  if (!match) {
    throw new Error(`Invalid privacy locales manifest: ${manifestPath}`);
  }
  const parsed = JSON.parse(match[1]);
  if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === 'string')) {
    throw new Error(`Invalid PRIVACY_LOCALES array in ${manifestPath}`);
  }
  return orderedLocales(parsed);
}

function localizedHref(slug, targetPath) {
  return `/${slug}${targetPath}`;
}

export function rewriteAnchorHrefs(html, slug) {
  // Process outside <script>...</script> so inert text/plain SVG islands stay byte-exact.
  return html.replace(/(<script\b[^>]*>[\s\S]*?<\/script>)|(<a\b[^>]*>)/gi, (whole, scriptBlock, openTag) => {
    if (scriptBlock) return scriptBlock;
    return openTag.replace(/\bhref="([^"]*)"/i, (attr, rawHref) => {
      if (RELATIVE_ROOT_LINKS.has(rawHref)) {
        return `href="${RELATIVE_ROOT_LINKS.get(rawHref)}"`;
      }
      if (LOCALIZED_LINK_TARGETS.has(rawHref)) {
        return `href="${localizedHref(slug, LOCALIZED_LINK_TARGETS.get(rawHref))}"`;
      }
      return attr;
    });
  });
}

const PICKER_LOCALE_ORDER = [
  'en-US',
  'id',
  'de',
  'es-419',
  'fr',
  'it',
  'pt-BR',
  'vi',
  'mr',
  'hi',
  'te',
  'th',
  'my',
  'zh-Hans',
  'ja',
  'ko',
];

const PICKER_GLOBE_SVG =
  '<svg class="lang-picker-globe" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.4 2.3 3.7 5.4 3.7 8.5S14.4 18.2 12 20.5C9.6 18.2 8.3 15.1 8.3 12S9.6 5.8 12 3.5Z"/></svg>';

function pickerDisplayOrder(packaged) {
  const rank = new Map(PICKER_LOCALE_ORDER.map((loc, idx) => [loc, idx]));
  return [...new Set(packaged)].sort((a, b) => {
    const ra = rank.has(a) ? rank.get(a) : PICKER_LOCALE_ORDER.length;
    const rb = rank.has(b) ? rank.get(b) : PICKER_LOCALE_ORDER.length;
    return ra !== rb ? ra - rb : a.localeCompare(b, 'en');
  });
}

// Hindi and Marathi letters join along the line above them. Letter spacing breaks that line.
// Vietnamese stacks two marks on a letter. Set tighter than this, a wrapped heading's lines can touch.
const headingStyles = (locale) => {
  if (['hi', 'mr'].includes(locale)) return 'html[lang] body :is(h1, h2, h3) { letter-spacing: normal; }\n';
  return locale === 'vi' ? 'html[lang] body h1 { line-height: 1.3; }\n' : '';
};

export function pickerStyles(route) {
  const isBrands = route.theme === 'brands';
  const isCentered = route.align === 'center';
  const triggerBg = isBrands ? 'var(--bg)' : 'var(--paper)';
  const trayBg = isBrands ? 'var(--surface)' : 'var(--cream-bright)';
  const border = isBrands ? 'var(--line)' : 'var(--hairline)';
  const borderStrong = isBrands ? 'var(--line)' : 'var(--hairline-2)';
  const softInk = isBrands ? 'var(--muted)' : 'var(--ink-soft-paper)';
  const hoverBorder = isBrands ? 'var(--muted)' : 'var(--ink-faint-paper)';
  const bodyFont = isBrands ? "'Inter', system-ui, -apple-system, sans-serif" : 'system-ui, -apple-system, sans-serif';
  const marginBlock = isCentered ? '1rem auto 0' : '1rem 0 0';
  const navMargin = isCentered ? '8px auto 0' : '8px 0 0';
  const justify = isCentered ? 'center' : 'flex-start';
  const darkBlock = isBrands
    ? `
@media (prefers-color-scheme: dark) {
  .lang-picker summary { background: var(--surface); }
  .lang-picker nav { background: #28231E; border-color: #443C34; }
  .lang-picker nav a:hover { background: rgb(241 236 228 / 0.08); }
  .lang-picker nav a[aria-current] { background: #493524; color: var(--ink); }
}`
    : '';

  return `
.lang-picker {
  display: block;
  margin: ${marginBlock};
  max-width: min(860px, 92vw);
  text-align: ${route.align};
  font-family: ${bodyFont};
}
.lang-picker summary {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  min-height: 44px;
  padding: 0 12px;
  border: 1px solid ${borderStrong};
  border-radius: 9px;
  background: ${triggerBg};
  color: var(--ink);
  font-family: ${bodyFont};
  font-size: 0.85rem;
  font-weight: 500;
  line-height: 1.2;
  white-space: nowrap;
  text-transform: none;
  cursor: pointer;
  list-style: none;
}
.lang-picker summary::-webkit-details-marker { display: none; }
.lang-picker-globe {
  width: 15px;
  height: 15px;
  flex: none;
  color: ${softInk};
}
.lang-picker summary::after {
  content: '';
  width: 6px;
  height: 6px;
  flex: none;
  margin-inline-start: 1px;
  border-right: 1.5px solid ${softInk};
  border-bottom: 1.5px solid ${softInk};
  transform: translateY(-1.5px) rotate(45deg);
  transition: transform 120ms ease;
}
.lang-picker[open] summary::after {
  transform: translateY(1.5px) rotate(-135deg);
}
.lang-picker summary:hover {
  border-color: ${hoverBorder};
}
.lang-picker summary:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}
.lang-picker nav {
  display: block;
  width: fit-content;
  max-width: 100%;
  margin: ${navMargin};
  padding: 6px;
  border: 1px solid ${borderStrong};
  border-radius: 9px;
  background: ${trayBg};
  font-family: ${bodyFont};
  font-size: 0.85rem;
  line-height: 1.3;
  text-align: start;
  text-transform: none;
}
.lang-picker ul {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-wrap: wrap;
  justify-content: ${justify};
  gap: 2px 4px;
}
.lang-picker li { margin: 0; padding: 0; }
.lang-picker li.lang-picker-auto {
  flex: 1 0 100%;
  display: flex;
  justify-content: ${justify};
  padding-bottom: 4px;
  margin-bottom: 4px;
  border-bottom: 1px solid ${border};
}
.lang-picker nav a {
  display: inline-flex;
  align-items: center;
  min-height: 44px;
  padding: 0 11px;
  margin: 0;
  border-radius: 6px;
  color: var(--ink);
  text-decoration: none;
  white-space: nowrap;
  text-transform: none;
  font-family: ${bodyFont};
  font-size: 0.85rem;
}
.lang-picker nav a:hover {
  background: rgb(26 26 26 / 0.06);
  color: var(--ink);
  text-decoration: none;
}
.lang-picker nav a:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}
.lang-picker nav a[aria-current] {
  background: var(--orange-wash, #FBEFDD);
  color: var(--ink);
  font-weight: 600;
  text-decoration: none;
}
.lang-picker .lang-picker-auto a {
  color: ${softInk};
}
.lang-picker .lang-picker-auto a:hover {
  color: var(--ink);
}${darkBlock}
@media (max-width: 420px) {
  .lang-picker nav a { white-space: normal; }
}
@media (prefers-reduced-motion: reduce) {
  .lang-picker summary::after { transition: none; }
}
@media print {
  .lang-picker { display: none; }
}
`;
}

export function buildPickerHTML(render, locale, packaged, route, prefixed, options = {}) {
  const currentName = autonymFor(locale);
  const currentLang = htmlLang(locale);
  const currentIsExactPage = options.currentIsExactPage ?? prefixed;
  const navLabel = escapeHTML(render(locale, 'solpbc.site.chrome.language', [], { useIsolating: false }));
  const summaryLabel = escapeHTML(
    render(locale, 'solpbc.site.chrome.language.current', [['language', currentName]], { useIsolating: false })
  );
  const items = [];
  if (prefixed) {
    const browserLabel = escapeHTML(
      render(locale, 'solpbc.site.chrome.language.browser', [], { useIsolating: false })
    );
    items.push(
      `<li class="lang-picker-auto"><a href="${escapeHTML(route.pickerTarget)}" hreflang="x-default">${browserLabel}</a></li>`
    );
  }
  for (const tag of pickerDisplayOrder(packaged)) {
    const slug = localeSlug(tag);
    const href = localizedHref(slug, route.pickerTarget);
    const isCurrent = tag === locale;
    const ariaCurrent = isCurrent ? (currentIsExactPage ? ' aria-current="page"' : ' aria-current="true"') : '';
    items.push(
      `<li><a href="${escapeHTML(href)}" lang="${escapeHTML(htmlLang(tag))}" hreflang="${escapeHTML(hreflangFor(tag))}"${ariaCurrent}>${escapeHTML(autonymFor(tag))}</a></li>`
    );
  }
  return (
    `<details class="lang-picker">` +
    `<summary aria-label="${summaryLabel}">${PICKER_GLOBE_SVG}<span lang="${escapeHTML(currentLang)}">${escapeHTML(currentName)}</span></summary>` +
    `<nav aria-label="${navLabel}"><ul>${items.join('')}</ul></nav>` +
    `</details>`
  );
}

export function buildHreflangTags(packaged, canonicalPath, indent) {
  const tags = [];
  for (const loc of orderedLocales(packaged)) {
    const url = loc === SOURCE_LOCALE
      ? `${SITE_ORIGIN}${canonicalPath}`
      : `${SITE_ORIGIN}/${localeSlug(loc)}${canonicalPath}`;
    tags.push(`${indent}<link rel="alternate" hreflang="${escapeHTML(hreflangFor(loc))}" href="${escapeHTML(url)}">`);
  }
  tags.push(`${indent}<link rel="alternate" hreflang="x-default" href="${escapeHTML(`${SITE_ORIGIN}${canonicalPath}`)}">`);
  return tags.join('\n');
}

// A readme badge is two fixed panels in the template's English artwork. A translated word
// gets a panel that is wider or narrower by the difference in estimated text width, so the
// English artwork (and the downloads that match it) never changes. Units are Verdana's at
// 11px; the panels' own padding absorbs the difference between readers' fonts.
const BADGES = {
  vit: { words: [null, 'solpbc.site.brands.enabled'], panels: [38, 70], shown: 160 },
  social: { words: ['solpbc.site.brands.opensource', 'solpbc.site.brands.social'], panels: [88, 68], shown: 188 },
};
const FULL_WIDTH = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\u30fc]/u;
const SCRIPT_UNITS = [
  [/\p{Script=Myanmar}/u, 8.6],
  [/\p{Script=Telugu}/u, 8.6],
  [/\p{Script=Devanagari}/u, 6],
  [/\p{Script=Thai}/u, 5.8],
  [/[ijl]/, 3.1],
  [/[frt\s]/, 4.4],
  [/[cksvxyz]/, 5.8],
  [/[mw]/, 10.4],
];

export function badgeTextWidth(text) {
  let width = 0;
  for (const ch of text.normalize('NFC')) {
    if (FULL_WIDTH.test(ch)) {
      width += 11;
      continue;
    }
    for (const part of ch.normalize('NFD')) {
      if (/\p{Mn}/u.test(part)) continue;
      width += SCRIPT_UNITS.find(([re]) => re.test(part))?.[1] ?? 6.8;
    }
  }
  return width;
}

export function badgeGeometry(name, textFor) {
  const badge = BADGES[name];
  if (!badge) throw new Error(`Unknown badge ${name}`);
  const [left, right] = badge.panels.map((panel, i) => {
    const id = badge.words[i];
    if (!id) return panel;
    return Math.round(panel + badgeTextWidth(textFor(id, false)) - badgeTextWidth(textFor(id, true)));
  });
  const total = left + right;
  const english = badge.panels[0] + badge.panels[1];
  return {
    left, right, total,
    seam: left - 0.5,
    leftText: left / 2,
    rightText: left + right / 2 - 1,
    shown: Math.round((badge.shown * total) / english),
  };
}

export function buildPages(root, render, locale = SOURCE_LOCALE, options = {}) {
  const base = join(root, 'i18n/templates');
  const inline = JSON.parse(readFileSync(join(base, 'inline.json'), 'utf8'));
  const packaged = orderedLocales(options.packagedLocales ?? readPackagedLocales(root));
  const privacyLocales = orderedLocales(options.privacyLocales ?? readPrivacyLocales(root));
  const prefixed = Boolean(options.prefixed);
  const multiLocale = packaged.length > 1;
  const slug = localeSlug(locale);
  const pages = new Map();

  function walk(rel = '') {
    for (const ent of readdirSync(join(base, rel), { withFileTypes: true })) {
      const name = join(rel, ent.name);
      if (ent.isDirectory()) { walk(name); continue; }
      if (!/\.(html|js)$/.test(name)) continue;
      let source = readFileSync(join(base, name), 'utf8');
      if (name === 'worker.js') {
        source = source.replace(
          '/*__PACKAGED_LOCALES__*/[\'en-US\']',
          JSON.stringify(packaged)
        );
      }
      source = source.replace(/%%badge:(\w+)\.(\w+)%%/g, (_, badge, key) => {
        const value = badgeGeometry(badge, (id, english) =>
          render(english ? SOURCE_LOCALE : locale, id, [], { useIsolating: false }))[key];
        if (value === undefined) throw new Error(`${name}: unknown badge value ${badge}.${key}`);
        return String(value);
      });
      source = source.replace(/%%([^%]+)%%/g, (_, token) => {
        const match = /^(html|rich|attr|js|css):(solpbc\.[a-zA-Z0-9.]+)(?: (\{.*\}))?$/.exec(token);
        if (!match) throw new Error(`${name}: invalid token ${token}`);
        const [, mode, id, rawArgs] = match;
        const args = Object.entries(rawArgs ? JSON.parse(rawArgs) : {});
        const value = render(locale, id, args, { useIsolating: false });
        if (mode === 'js') return JSON.stringify(value).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
        if (mode === 'css') return cssString(value);
        if (mode === 'attr') {
          if (inline[id]) throw new Error(`${id}: inline message used as an attribute`);
          return escapeHTML(value);
        }
        return inlineHTML(value, inline[id], mode === 'rich');
      });
      if (source.includes('%%')) throw new Error(`${name}: unresolved token`);

      if (name.endsWith('.html')) {
        const route = PAGE_ROUTES[name];
        if (!route) throw new Error(`${name}: missing PAGE_ROUTES entry`);
        const hasPrivacyLink = source.includes('href="/privacy"');

        if (multiLocale || locale !== SOURCE_LOCALE) {
          source = source.replace(
            /<html lang="en">/,
            `<html lang="${escapeHTML(htmlLang(locale))}" dir="${escapeHTML(dirFor(locale))}">`
          );
        }

        if (prefixed) {
          // Make root-relative icon/image paths safe under /<slug>/.
          source = source
            .replace(/\bhref="static\//g, 'href="/static/')
            .replace(/\bsrc="static\//g, 'src="/static/');
          source = rewriteAnchorHrefs(source, slug);
          source = source.replace(
            'action="/api/contact"',
            `action="/api/contact?lang=${escapeHTML(slug)}"`
          );
        }

        if (locale !== SOURCE_LOCALE) {
          source = source
            .replace('src="/brands/brand.js"', `src="/${escapeHTML(slug)}/brands/brand.js"`)
            .replace('src="/contact/contact.js"', `src="/${escapeHTML(slug)}/contact/contact.js"`);
        }

        if (route.canonicalPath !== null && (multiLocale || locale !== SOURCE_LOCALE)) {
          const canonicalUrl = locale === SOURCE_LOCALE
            ? `${SITE_ORIGIN}${route.canonicalPath}`
            : `${SITE_ORIGIN}/${slug}${route.canonicalPath}`;
          const emitHreflang = multiLocale && route.indexable && !(prefixed && locale === SOURCE_LOCALE);
          source = source.replace(
            /^([ \t]*)<link rel="canonical" href="[^"]*">/m,
            (_, indent) => {
              const canonLine = `${indent}<link rel="canonical" href="${escapeHTML(canonicalUrl)}">`;
              return emitHreflang
                ? `${canonLine}\n${buildHreflangTags(packaged, route.canonicalPath, indent)}`
                : canonLine;
            }
          );
          source = source.replace(
            /<meta property="og:url" content="[^"]*">/,
            `<meta property="og:url" content="${escapeHTML(canonicalUrl)}">`
          );
        }

        if (locale !== SOURCE_LOCALE && hasPrivacyLink && !privacyLocales.includes(locale) && source.includes('</footer>')) {
          const notice = escapeHTML(render(locale, 'solpbc.site.chrome.english.notice', [], { useIsolating: false }));
          const noticeMargin = route.align === 'center' ? '8px auto 0' : '8px 0 0';
          source = source.replace('</footer>', `<p class="english-notice" style="margin:${noticeMargin}">${notice}</p></footer>`);
        }

        if (multiLocale && source.includes('</footer>')) {
          source = source.replace(
            /^([ \t]*)<\/style>/m,
            (_, indent) => `${pickerStyles(route).trimStart()}${headingStyles(locale)}${indent}</style>`
          );
          const picker = buildPickerHTML(render, locale, packaged, route, prefixed);
          source = source.replace(
            /([ \t]*)<\/footer>/,
            (_, indent) => `${indent}${picker}\n${indent}</footer>`
          );
        }
      }
      pages.set(name, source);
    }
  }
  walk();
  return pages;
}
