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
  ['https://solpbc.org', '/'],
  ['https://solpbc.org/', '/'],
  ['https://solpbc.org/contact', '/contact'],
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

function localizedHref(slug, targetPath) {
  return `/${slug}${targetPath}`;
}

function rewriteAnchorHrefs(html, slug) {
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

function pickerStyles(route) {
  const isBrands = route.theme === 'brands';
  const isCentered = route.align === 'center';
  const surface = isBrands ? 'var(--surface)' : 'var(--paper)';
  const border = isBrands ? 'var(--line)' : 'var(--hairline)';
  const borderStrong = isBrands ? 'var(--line)' : 'var(--hairline-2)';
  const muted = isBrands ? 'var(--muted)' : 'var(--ink-faint-paper)';
  const link = isBrands ? 'var(--accent)' : 'var(--orange-text-aa)';
  const bodyFont = isBrands ? "'Inter', system-ui, -apple-system, sans-serif" : 'system-ui, -apple-system, sans-serif';
  const marginBlock = isCentered ? '1rem auto 0' : '1rem 0 0';
  const navMargin = isCentered ? '0.6rem auto 0' : '0.6rem 0 0';
  const justify = isCentered ? 'center' : 'flex-start';

  return `
.lang-picker {
  display: block;
  margin: ${marginBlock};
  max-width: min(600px, 90vw);
  text-align: ${route.align};
}
.lang-picker summary {
  display: inline-flex;
  align-items: center;
  gap: 0.45em;
  min-height: 44px;
  padding: 0.45rem 0.9rem;
  border: 1px solid ${borderStrong};
  border-radius: 9px;
  background: ${surface};
  color: ${muted};
  font-family: ${bodyFont};
  font-size: 0.85rem;
  line-height: 1.3;
  text-transform: none;
  cursor: pointer;
  list-style: none;
}
.lang-picker summary::-webkit-details-marker { display: none; }
.lang-picker summary::after {
  content: '';
  width: 0.42em;
  height: 0.42em;
  border-right: 1.5px solid currentColor;
  border-bottom: 1.5px solid currentColor;
  transform: translateY(-0.12em) rotate(45deg);
}
.lang-picker[open] summary::after {
  transform: translateY(0.14em) rotate(225deg);
}
.lang-picker summary:hover {
  color: var(--ink);
  border-color: ${muted};
}
.lang-picker summary:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}
.lang-picker nav {
  display: block;
  margin: ${navMargin};
  padding: 0.4rem 0.5rem;
  border: 1px solid ${border};
  border-radius: 9px;
  background: ${surface};
  font-family: ${bodyFont};
  font-size: 0.85rem;
  line-height: 1.3;
  text-transform: none;
}
.lang-picker ul {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-wrap: wrap;
  justify-content: ${justify};
  gap: 0.1rem 0.35rem;
}
.lang-picker li { margin: 0; padding: 0; }
.lang-picker nav a {
  display: inline-flex;
  align-items: center;
  min-height: 44px;
  padding: 0.25rem 0.6rem;
  margin: 0;
  border-radius: 6px;
  color: ${link};
  text-decoration: underline;
  text-decoration-thickness: 1px;
  text-underline-offset: 0.18em;
  text-transform: none;
  font-family: ${bodyFont};
  font-size: 0.85rem;
}
.lang-picker nav a:hover {
  color: ${link};
  text-decoration-thickness: 2px;
}
.lang-picker nav a[aria-current] {
  color: var(--ink);
  font-weight: 600;
  text-decoration: none;
}
.lang-picker .lang-picker-auto a {
  color: ${muted};
}
.lang-picker .lang-picker-auto a:hover {
  color: ${link};
}
`;
}

function buildPickerHTML(render, locale, packaged, route, prefixed) {
  const currentName = autonymFor(locale);
  const currentLang = htmlLang(locale);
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
  for (const tag of orderedLocales(packaged)) {
    const slug = localeSlug(tag);
    const href = localizedHref(slug, route.pickerTarget);
    const isCurrent = tag === locale;
    const ariaCurrent = isCurrent ? (prefixed ? ' aria-current="page"' : ' aria-current="true"') : '';
    items.push(
      `<li><a href="${escapeHTML(href)}" lang="${escapeHTML(htmlLang(tag))}" hreflang="${escapeHTML(hreflangFor(tag))}"${ariaCurrent}>${escapeHTML(autonymFor(tag))}</a></li>`
    );
  }
  return (
    `<details class="lang-picker">` +
    `<summary aria-label="${summaryLabel}"><span lang="${escapeHTML(currentLang)}">${escapeHTML(currentName)}</span></summary>` +
    `<nav aria-label="${navLabel}"><ul>${items.join('')}</ul></nav>` +
    `</details>`
  );
}

function buildHreflangTags(packaged, canonicalPath, indent) {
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

export function buildPages(root, render, locale = SOURCE_LOCALE, options = {}) {
  const base = join(root, 'i18n/templates');
  const inline = JSON.parse(readFileSync(join(base, 'inline.json'), 'utf8'));
  const packaged = orderedLocales(options.packagedLocales ?? readPackagedLocales(root));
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

        if (locale !== SOURCE_LOCALE && source.includes('href="/privacy"') && source.includes('</footer>')) {
          const notice = escapeHTML(render(locale, 'solpbc.site.chrome.english.notice', [], { useIsolating: false }));
          const noticeMargin = route.align === 'center' ? '8px auto 0' : '8px 0 0';
          source = source.replace('</footer>', `<p class="english-notice" style="margin:${noticeMargin}">${notice}</p></footer>`);
        }

        if (multiLocale && source.includes('</footer>')) {
          source = source.replace(
            /^([ \t]*)<\/style>/m,
            (_, indent) => `${pickerStyles(route).trimStart()}${indent}</style>`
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
