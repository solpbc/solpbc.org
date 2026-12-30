// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  autonymFor,
  dirFor,
  hreflangFor,
  htmlLang,
  localeSlug,
  orderedLocales,
  parseLocalePrefix,
} from './locale.mjs';
import { buildPages } from './render-pages.mjs';
import { negotiateAcceptLanguage, render } from '../i18n/generated/esm/solpbc-org/api.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TEN_LOCALES = ['de', 'en-US', 'es-419', 'fr', 'hi', 'it', 'my', 'te', 'th', 'zh-Hans'];

test('shared negotiator handles site Accept-Language cases', () => {
  const cases = [
    [null, 'en-US'],
    [undefined, 'en-US'],
    ['', 'en-US'],
    ['*', 'en-US'],
    ['en', 'en-US'],
    ['en-US', 'en-US'],
    ['en-GB,de;q=0.9', 'en-US'],
    ['en-Cyrl,de;q=0.8', 'de'],
    ['de', 'de'],
    ['de-DE,de;q=0.9,en;q=0.8', 'de'],
    ['de-AT', 'de'],
    ['es', 'es-419'],
    ['es-ES', 'es-419'],
    ['es-ES,es;q=0.9', 'es-419'],
    ['es-Latn-ES', 'es-419'],
    ['es-Latn', 'es-419'],
    ['es-MX', 'es-419'],
    ['es-AR', 'es-419'],
    ['es-US', 'es-419'],
    ['es-419', 'es-419'],
    ['es-BR', 'es-419'],
    ['es-GQ', 'en-US'],
    ['es-JP', 'es-419'],
    ['es-ES-1996', 'en-US'],
    ['es-Cyrl-MX', 'en-US'],
    ['es-Cyrl-419', 'en-US'],
    ['es-Cyrl-ES', 'en-US'],
    ['zh-TW', 'en-US'],
    ['zh-HK', 'en-US'],
    ['zh-MO', 'en-US'],
    ['zh-Hant', 'en-US'],
    ['zh-Hant-CN', 'en-US'],
    ['zh-TW,zh;q=0.9', 'en-US'],
    ['zh-TW,zh;q=0.9,en;q=0.8', 'en-US'],
    ['zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7', 'en-US'],
    ['zh-HK,zh-TW;q=0.9,zh;q=0.8,en;q=0.7', 'en-US'],
    ['zh-Hant,zh;q=0.9,de;q=0.8', 'de'],
    ['zh-TW-u-ca-roc,zh;q=0.9', 'en-US'],
    ['zh-TW,zh-u-ca-gregory;q=0.9', 'en-US'],
    ['zh-Latn,zh;q=0.9,fr;q=0.8', 'fr'],
    ['zh-TW,zh-CN;q=0.8', 'zh-Hans'],
    ['zh-CN,zh;q=0.9,en;q=0.8', 'zh-Hans'],
    ['zh-SG', 'zh-Hans'],
    ['zh-MY', 'zh-Hans'],
    ['zh-Hans-TW', 'zh-Hans'],
    ['zh-Hans', 'zh-Hans'],
    ['zh', 'zh-Hans'],
    ['zh-u-ca-gregory', 'zh-Hans'],
    ['zh_TW,zh;q=0.9', 'en-US'],
    ['es_MX', 'es-419'],
    ['hi-Latn', 'en-US'],
    ['hi-Latn,it;q=0.7', 'it'],
    ['hi', 'hi'],
    ['hi-IN', 'hi'],
    ['te-IN', 'te'],
    ['th', 'th'],
    ['th-TH', 'th'],
    ['my-MM', 'my'],
    ['fr-CA', 'fr'],
    ['it-CH', 'it'],
    ['de;q=0,fr;q=0.5', 'fr'],
    ['de;q=1.5,fr;q=0.5', 'fr'],
    ['de;q=1.,fr;q=0.9', 'de'],
    ['de;q = 0.9,fr;q=0.5', 'fr'],
    ['de;,fr;q=0.5', 'fr'],
    ['de;ext=1,fr;q=0.5', 'fr'],
    ['und,de;q=0.8', 'de'],
    ['de;q=abc,fr;q=0.5', 'fr'],
    ['de;q=0.9;q=0.1,fr;q=0.5', 'fr'],
    ['de;q=0.5,fr;q=0.5', 'de'],
    ['fr;q=0.5,de;q=0.5', 'fr'],
    ['bad_tag_12345,th;q=0.8', 'th'],
  ];

  for (const [header, expected] of cases) {
    assert.equal(negotiateAcceptLanguage(header, TEN_LOCALES), expected, `Accept-Language: ${String(header)}`);
  }

  // No unapproved sibling fallback for future region-qualified catalogs.
  for (const tag of ['pt', 'pt-PT', 'pt-AO', 'pt-PT,en;q=0.8']) {
    assert.equal(negotiateAcceptLanguage(tag, ['en-US', 'pt-BR']), 'pt-BR', tag);
  }
  for (const tag of ['id', 'id-ID', 'in', 'in-ID', 'ms-MY,id;q=0.8']) {
    assert.equal(negotiateAcceptLanguage(tag, ['en-US', 'id']), 'id', tag);
  }
  assert.equal(negotiateAcceptLanguage('ms-MY', ['en-US', 'id']), 'en-US');
  for (const tag of ['ja', 'ja-JP', 'ja-Jpan-JP', 'tr-TR,ja;q=0.8']) {
    assert.equal(negotiateAcceptLanguage(tag, ['en-US', 'ja']), 'ja', tag);
  }
  assert.equal(negotiateAcceptLanguage('ja-Latn', ['en-US', 'ja']), 'en-US');
  for (const tag of ['ko', 'ko-KR', 'ko-Kore-KR', 'tr-TR,ko;q=0.8']) {
    assert.equal(negotiateAcceptLanguage(tag, ['en-US', 'ko']), 'ko', tag);
  }
  assert.equal(negotiateAcceptLanguage('ko-Latn', ['en-US', 'ko']), 'en-US');
  for (const tag of ['mr', 'mr-IN', 'mr-Deva-IN', 'tr-TR,mr;q=0.8']) {
    assert.equal(negotiateAcceptLanguage(tag, ['en-US', 'hi', 'mr']), 'mr', tag);
  }
  assert.equal(negotiateAcceptLanguage('mr-Latn', ['en-US', 'hi', 'mr']), 'en-US');
  for (const tag of ['vi', 'vi-VN', 'vi-Latn-VN', 'tr-TR,vi;q=0.8']) {
    assert.equal(negotiateAcceptLanguage(tag, ['en-US', 'vi']), 'vi', tag);
  }
  assert.equal(negotiateAcceptLanguage('pt-Cyrl', ['en-US', 'pt-BR']), 'en-US');
  assert.equal(negotiateAcceptLanguage('pt-BR', ['en-US', 'pt-BR']), 'pt-BR');

  // Even if literal 'zh' were packaged, Traditional Chinese blocks trailing bare 'zh'.
  assert.equal(negotiateAcceptLanguage('zh-TW,zh;q=0.9', ['en-US', 'zh']), 'en-US');

  // Single-locale builds always return en-US.
  assert.equal(negotiateAcceptLanguage('de-DE,de;q=0.9', ['en-US']), 'en-US');
});

test('locale metadata mappings follow URL, HTML and hreflang rules', () => {
  assert.equal(localeSlug('en-US'), 'en');
  assert.equal(localeSlug('zh-Hans'), 'zh-hans');
  assert.equal(localeSlug('es-419'), 'es-419');
  assert.equal(htmlLang('en-US'), 'en');
  assert.equal(htmlLang('zh-Hans'), 'zh-Hans');
  assert.equal(htmlLang('es-419'), 'es-419');
  assert.equal(hreflangFor('en-US'), 'en');
  assert.equal(hreflangFor('es-419'), 'es');
  assert.equal(hreflangFor('pt-BR'), 'pt');
  assert.equal(hreflangFor('zh-Hans'), 'zh-Hans');
  assert.equal(dirFor('en-US'), 'ltr');
  assert.equal(dirFor('th'), 'ltr');
  assert.equal(dirFor('ar'), 'rtl');
  assert.equal(autonymFor('de'), 'Deutsch');
  assert.equal(autonymFor('th'), 'ไทย');
  assert.ok(autonymFor('ja').length > 0);
  assert.deepEqual(orderedLocales(TEN_LOCALES)[0], 'en-US');
});

test('parseLocalePrefix matches canonical lowercase slugs and normalizes aliases', () => {
  assert.deepEqual(parseLocalePrefix('/de/brands/', TEN_LOCALES), {
    locale: 'de',
    slug: 'de',
    rest: '/brands/',
    redirect: null,
    hadTrailingSlash: true,
  });
  assert.deepEqual(parseLocalePrefix('/en', TEN_LOCALES), {
    locale: 'en-US',
    slug: 'en',
    rest: '/',
    redirect: null,
    hadTrailingSlash: false,
  });
  assert.equal(parseLocalePrefix('/zh-Hans/contact', TEN_LOCALES).redirect, '/zh-hans/contact');
  assert.equal(parseLocalePrefix('/en-US/', TEN_LOCALES).redirect, '/en/');
  assert.equal(parseLocalePrefix('/en-us', TEN_LOCALES).redirect, '/en/');
  assert.equal(parseLocalePrefix('/DE/brands/', TEN_LOCALES).redirect, '/de/brands/');
  assert.equal(parseLocalePrefix('/privacy', TEN_LOCALES), null);
  assert.equal(parseLocalePrefix('/blog/contact/', TEN_LOCALES), null);
});

test('public/_headers base CSP is byte-identical to worker.js SECURITY_HEADERS', () => {
  const headersFile = readFileSync(join(ROOT, 'public/_headers'), 'utf8');
  const hMatch = /^\s*Content-Security-Policy:\s*(.+)$/m.exec(headersFile);
  assert.ok(hMatch, 'missing CSP in public/_headers');
  const workerSource = readFileSync(join(ROOT, 'i18n/templates/worker.js'), 'utf8');
  const wMatch = /'Content-Security-Policy':\s*\n\s*"([^"]+)"/.exec(workerSource);
  assert.ok(wMatch, 'missing CSP in worker.js template');
  assert.equal(hMatch[1].trim(), wMatch[1]);
});

async function loadMultiLocaleWorker(privacyLocales = ['en-US']) {
  const tmp = mkdtempSync(join(tmpdir(), 'solpbc-worker-test-'));
  const privacyModPath = join(tmp, 'privacy-locales.mjs');
  writeFileSync(privacyModPath, `export const PRIVACY_LOCALES = ${JSON.stringify(privacyLocales)};\n`);
  const pages = buildPages(
    ROOT,
    (_locale, id, args, options) => render('en-US', id, args, options),
    'en-US',
    { packagedLocales: TEN_LOCALES, privacyLocales, prefixed: false }
  );
  const workerCode = pages.get('worker.js')
    .replace("'./bin/locale.mjs'", JSON.stringify(new URL('./locale.mjs', import.meta.url).href))
    .replace(
      "'./i18n/generated/esm/solpbc-org/api.mjs'",
      JSON.stringify(new URL('../i18n/generated/esm/solpbc-org/api.mjs', import.meta.url).href),
    )
    .replace(
      "'./i18n/privacy/locales.mjs'",
      JSON.stringify(pathToFileURL(privacyModPath).href),
    );
  const workerPath = join(tmp, 'worker.mjs');
  writeFileSync(workerPath, workerCode);
  const mod = await import(pathToFileURL(workerPath).href);
  return { worker: mod.default, cleanup: () => rmSync(tmp, { recursive: true, force: true }) };
}

function makeMockAssets(files) {
  return {
    async fetch(input) {
      const req = input instanceof Request ? input : new Request(input);
      const url = new URL(req.url);
      const entry = files[url.pathname];
      if (!entry) return new Response('not found', { status: 404 });
      const etag = entry.etag ?? `"etag-${url.pathname}"`;
      if (req.headers.get('If-None-Match') === etag) {
        return new Response(null, {
          status: 304,
          headers: {
            ETag: etag,
            'cf-cache-status': 'HIT',
            age: '42',
          },
        });
      }
      return new Response(req.method === 'HEAD' ? null : entry.body, {
        status: 200,
        headers: {
          'Content-Type': entry.type ?? 'text/html; charset=utf-8',
          ETag: etag,
          'cf-cache-status': 'HIT',
          age: '42',
        },
      });
    },
  };
}

test('worker negotiates bare routes, serves explicit prefixes, guards _auto, and preserves cookies/CSP', async () => {
  const { worker, cleanup } = await loadMultiLocaleWorker();
  try {
    const env = {
      ASSETS: makeMockAssets({
        '/': { body: '<html lang="en">home-en</html>', etag: '"h-en"' },
        '/_auto/de/': { body: '<html lang="de">home-de</html>', etag: '"h-de"' },
        '/_auto/es-419/': { body: '<html lang="es-419">home-es</html>', etag: '"h-es"' },
        '/_auto/th/': { body: '<html lang="th">home-th</html>', etag: '"h-th"' },
        '/_auto/de/contact/': { body: '<html lang="de">contact-de</html>' },
        '/_auto/de/brands/': { body: '<html lang="de">brands-de</html>' },
        '/_auto/de/contact/thanks/': { body: '<html lang="de">thanks-de</html>' },
        '/404': { body: '<html lang="en">404-en</html>' },
        '/_auto/de/404': { body: '<html lang="de">404-de</html>' },
        '/en/': { body: '<html lang="en">explicit-en</html>' },
        '/de/': { body: '<html lang="de">explicit-de</html>' },
        '/de/brands/': { body: '<html lang="de">explicit-brands-de</html>' },
        '/de/contact/': { body: '<html lang="de">explicit-contact-de</html>' },
        '/de/contact/contact.js': { body: '/* de */', type: 'application/javascript' },
        '/de/404': { body: '<html lang="de">explicit-404-de</html>' },
        '/privacy': { body: '<html lang="en">privacy-en</html>', etag: '"p-en"' },
        '/en/privacy': { body: '<html lang="en">explicit-privacy-en</html>' },
        '/de/privacy': { body: '<html lang="en">explicit-privacy-de-en-fallback</html>' },
        '/privacy/changelog.html': { body: '<html>privacy-changelog</html>' },
        '/brands/assets/sol-pbc.zip': { body: 'zip', type: 'application/zip' },
      }),
    };
    const ctx = { waitUntil() {} };

    // Bare Accept-Language negotiation
    for (const [accept, lang, needle] of [
      ['de', 'de', 'home-de'],
      ['es-ES', 'es-419', 'home-es'],
      ['es-JP', 'es-419', 'home-es'],
      ['und,de;q=0.8', 'de', 'home-de'],
      ['de;q = 0.9,th;q=0.5', 'th', 'home-th'],
      ['zh-TW,zh;q=0.9', 'en', 'home-en'],
      ['th', 'th', 'home-th'],
      [null, 'en', 'home-en'],
    ]) {
      const headers = accept ? { 'Accept-Language': accept } : {};
      const res = await worker.fetch(new Request('https://solpbc.org/', { headers }), env, ctx);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('Content-Language'), lang);
      assert.equal(res.headers.get('Vary'), 'Accept-Language');
      assert.equal(res.headers.get('Cache-Control'), 'public, max-age=0, must-revalidate');
      assert.equal(res.headers.get('cf-cache-status'), null);
      assert.equal(res.headers.get('age'), null);
      assert.equal(res.headers.get('set-cookie'), null);
      assert.ok((await res.text()).includes(needle));
    }

    // HEAD preserves headers and sends empty body
    const headRes = await worker.fetch(
      new Request('https://solpbc.org/contact', {
        method: 'HEAD',
        headers: { 'Accept-Language': 'de-DE,de;q=0.9' },
      }),
      env,
      ctx
    );
    assert.equal(headRes.status, 200);
    assert.equal(headRes.headers.get('Content-Language'), 'de');
    assert.equal(headRes.headers.get('Vary'), 'Accept-Language');
    assert.match(headRes.headers.get('Content-Security-Policy'), /challenges\.cloudflare\.com/);
    assert.equal(await headRes.text(), '');

    // ETag scoping + If-None-Match isolation across locales
    const deRes = await worker.fetch(
      new Request('https://solpbc.org/', { headers: { 'Accept-Language': 'de' } }),
      env,
      ctx
    );
    assert.equal(deRes.headers.get('ETag'), '"h-de-de"');
    const notMod = await worker.fetch(
      new Request('https://solpbc.org/', {
        headers: { 'Accept-Language': 'de', 'If-None-Match': '"h-de-de"' },
      }),
      env,
      ctx
    );
    assert.equal(notMod.status, 304);
    assert.equal(notMod.headers.get('Vary'), 'Accept-Language');
    const crossLocale = await worker.fetch(
      new Request('https://solpbc.org/', {
        headers: { 'Accept-Language': 'de', 'If-None-Match': '"h-en-en"' },
      }),
      env,
      ctx
    );
    assert.equal(crossLocale.status, 200);

    // Explicit /<locale>/ routes emit Content-Language and NO Vary
    const expBrands = await worker.fetch(
      new Request('https://solpbc.org/de/brands/', { headers: { 'Accept-Language': 'en' } }),
      env,
      ctx
    );
    assert.equal(expBrands.status, 200);
    assert.equal(expBrands.headers.get('Content-Language'), 'de');
    assert.equal(expBrands.headers.get('Vary'), null);
    assert.equal(expBrands.headers.get('set-cookie'), null);
    assert.match(expBrands.headers.get('Content-Security-Policy'), /script-src 'self'/);
    assert.doesNotMatch(expBrands.headers.get('Content-Security-Policy'), /challenges\.cloudflare\.com/);

    const expContact = await worker.fetch(
      new Request('https://solpbc.org/de/contact', { headers: { 'Accept-Language': 'th' } }),
      env,
      ctx
    );
    assert.equal(expContact.status, 200);
    assert.equal(expContact.headers.get('Content-Language'), 'de');
    assert.equal(expContact.headers.get('Vary'), null);
    assert.match(expContact.headers.get('Content-Security-Policy'), /challenges\.cloudflare\.com/);

    const expEn = await worker.fetch(
      new Request('https://solpbc.org/en/', { headers: { 'Accept-Language': 'de' } }),
      env,
      ctx
    );
    assert.equal(expEn.status, 200);
    assert.equal(expEn.headers.get('Content-Language'), 'en');
    assert.equal(expEn.headers.get('Vary'), null);

    // Redirects
    for (const [path, status, loc] of [
      ['/en-US/', 301, '/en/'],
      ['/en-us/contact?x=1', 301, '/en/contact?x=1'],
      ['/zh-Hans/brands/', 301, '/zh-hans/brands/'],
      ['/de', 301, '/de/'],
      ['/de/brands', 301, '/de/brands/'],
      ['/brands', 301, '/brands/'],
      ['/index.html', 307, '/'],
      ['/brands/mark', 301, 'https://solstone.app/brand/logo'],
    ]) {
      const res = await worker.fetch(new Request(`https://solpbc.org${path}`), env, ctx);
      assert.equal(res.status, status, path);
      assert.equal(res.headers.get('Location'), loc, path);
    }

    // Internal /_auto/* is never directly reachable
    const autoProbe = await worker.fetch(
      new Request('https://solpbc.org/_auto/de/', { headers: { 'Accept-Language': 'de' } }),
      env,
      ctx
    );
    assert.equal(autoProbe.status, 404);
    assert.equal(autoProbe.headers.get('Vary'), 'Accept-Language');
    assert.ok((await autoProbe.text()).includes('404-de'));

    // Localized 404 under /<slug>/* has NO Vary and stays in that locale
    const loc404 = await worker.fetch(
      new Request('https://solpbc.org/de/missing', { headers: { 'Accept-Language': 'th' } }),
      env,
      ctx
    );
    assert.equal(loc404.status, 404);
    assert.equal(loc404.headers.get('Content-Language'), 'de');
    assert.equal(loc404.headers.get('Vary'), null);
    assert.ok((await loc404.text()).includes('explicit-404-de'));

    // Bare 404 negotiates Accept-Language
    const bare404 = await worker.fetch(
      new Request('https://solpbc.org/missing', { headers: { 'Accept-Language': 'de' } }),
      env,
      ctx
    );
    assert.equal(bare404.status, 404);
    assert.equal(bare404.headers.get('Content-Language'), 'de');
    assert.equal(bare404.headers.get('Vary'), 'Accept-Language');
    assert.ok((await bare404.text()).includes('404-de'));

    // Non-JS POST /api/contact preserves valid locale slug and rejects invalid ones
    const postDe = await worker.fetch(
      new Request('https://solpbc.org/api/contact?lang=de', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'email=bad&message=hi',
      }),
      env,
      ctx
    );
    assert.equal(postDe.status, 303);
    assert.equal(postDe.headers.get('Location'), '/de/contact?error=1');

    const postBadLang = await worker.fetch(
      new Request('https://solpbc.org/api/contact?lang=https://evil.example', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'email=bad&message=hi',
      }),
      env,
      ctx
    );
    assert.equal(postBadLang.status, 303);
    assert.equal(postBadLang.headers.get('Location'), '/contact?error=1');

    // Non-catalog English assets pass through unvaried
    const zip = await worker.fetch(
      new Request('https://solpbc.org/brands/assets/sol-pbc.zip', {
        headers: { 'Accept-Language': 'de' },
      }),
      env,
      ctx
    );
    assert.equal(zip.status, 200);
    assert.equal(zip.headers.get('Vary'), null);

    // Unsupported method returns 405
    const del = await worker.fetch(new Request('https://solpbc.org/', { method: 'DELETE' }), env, ctx);
    assert.equal(del.status, 405);
    assert.equal(del.headers.get('Allow'), 'GET, HEAD');
  } finally {
    cleanup();
  }
});

test('worker negotiates /privacy against PRIVACY_LOCALES, honors fallback headers, and keeps /privacy/changelog in English', async () => {
  // 1. With PRIVACY_LOCALES = ['en-US'] (no translations yet)
  {
    const { worker, cleanup } = await loadMultiLocaleWorker(['en-US']);
    try {
      const env = {
        ASSETS: makeMockAssets({
          '/privacy': { body: '<html lang="en">privacy-en</html>', etag: '"p-en"' },
          '/en/privacy': { body: '<html lang="en">privacy-explicit-en</html>' },
          '/de/privacy': { body: '<html lang="en">privacy-de-fallback-en</html>' },
          '/de/404': { body: '<html lang="de">404-de</html>' },
          '/404': { body: '<html lang="en">404-en</html>' },
          '/_auto/de/404': { body: '<html lang="de">auto-404-de</html>' },
          '/privacy/changelog.html': { body: '<html>changelog</html>' },
        }),
      };
      const ctx = { waitUntil() {} };

      // Bare /privacy negotiates to en-US even when browser prefers de
      const bare = await worker.fetch(
        new Request('https://solpbc.org/privacy', { headers: { 'Accept-Language': 'de,fr;q=0.8' } }),
        env,
        ctx
      );
      assert.equal(bare.status, 200);
      assert.equal(bare.headers.get('Content-Language'), 'en');
      assert.equal(bare.headers.get('Vary'), 'Accept-Language');
      assert.equal(bare.headers.get('ETag'), '"p-en-en"');
      assert.equal(bare.headers.get('set-cookie'), null);
      assert.doesNotMatch(bare.headers.get('Content-Security-Policy'), /script-src/);
      assert.ok((await bare.text()).includes('privacy-en'));

      // Explicit untranslated /de/privacy serves English with honest Content-Language: en and NO Vary
      const expUntranslated = await worker.fetch(
        new Request('https://solpbc.org/de/privacy', { headers: { 'Accept-Language': 'de' } }),
        env,
        ctx
      );
      assert.equal(expUntranslated.status, 200);
      assert.equal(expUntranslated.headers.get('Content-Language'), 'en');
      assert.equal(expUntranslated.headers.get('Vary'), null);
      assert.ok((await expUntranslated.text()).includes('privacy-de-fallback-en'));

      // Trailing slash, .html, and case/alias redirects preserve query strings
      for (const [path, status, loc] of [
        ['/privacy/', 307, '/privacy'],
        ['/privacy/?x=1', 307, '/privacy?x=1'],
        ['/privacy.html?x=1', 307, '/privacy?x=1'],
        ['/de/privacy/?x=1', 307, '/de/privacy?x=1'],
        ['/de/privacy.html', 307, '/de/privacy'],
        ['/DE/privacy?a=1', 301, '/de/privacy?a=1'],
        ['/zh-Hans/privacy', 301, '/zh-hans/privacy'],
        ['/en-US/privacy?b=2', 301, '/en/privacy?b=2'],
      ]) {
        const res = await worker.fetch(new Request(`https://solpbc.org${path}`), env, ctx);
        assert.equal(res.status, status, path);
        assert.equal(res.headers.get('Location'), loc, path);
      }

      // Direct /_auto/*/privacy returns 404
      const autoProbe = await worker.fetch(
        new Request('https://solpbc.org/_auto/de/privacy', { headers: { 'Accept-Language': 'de' } }),
        env,
        ctx
      );
      assert.equal(autoProbe.status, 404);
      assert.equal(autoProbe.headers.get('Vary'), 'Accept-Language');

      // /privacy/changelog stays unvaried English; /de/privacy/changelog returns localized 404
      const cl = await worker.fetch(
        new Request('https://solpbc.org/privacy/changelog', { headers: { 'Accept-Language': 'de' } }),
        env,
        ctx
      );
      assert.equal(cl.status, 200);
      assert.equal(cl.headers.get('Vary'), null);
      assert.ok((await cl.text()).includes('changelog'));

      const locCl = await worker.fetch(
        new Request('https://solpbc.org/de/privacy/changelog', { headers: { 'Accept-Language': 'de' } }),
        env,
        ctx
      );
      assert.equal(locCl.status, 404);
      assert.equal(locCl.headers.get('Content-Language'), 'de');
      assert.equal(locCl.headers.get('Vary'), null);
    } finally {
      cleanup();
    }
  }

  // 2. With PRIVACY_LOCALES = ['en-US', 'es-419'] (partial language rollout)
  {
    const { worker, cleanup } = await loadMultiLocaleWorker(['en-US', 'es-419']);
    try {
      const env = {
        ASSETS: makeMockAssets({
          '/privacy': { body: '<html lang="en">privacy-en</html>', etag: '"p-en"' },
          '/_auto/es-419/privacy': { body: '<html lang="es-419">privacy-es</html>', etag: '"p-es"' },
          '/es-419/privacy': { body: '<html lang="es-419">explicit-privacy-es</html>' },
          '/fr/privacy': { body: '<html lang="en">explicit-privacy-fr-en</html>' },
          '/en/privacy': { body: '<html lang="en">explicit-privacy-en</html>' },
          '/404': { body: '<html lang="en">404-en</html>' },
        }),
      };
      const ctx = { waitUntil() {} };

      // Primary untranslated (fr) falls back to secondary translated (es) rather than English!
      const fallbackToSecond = await worker.fetch(
        new Request('https://solpbc.org/privacy', { headers: { 'Accept-Language': 'fr,es-ES;q=0.8,en;q=0.5' } }),
        env,
        ctx
      );
      assert.equal(fallbackToSecond.status, 200);
      assert.equal(fallbackToSecond.headers.get('Content-Language'), 'es-419');
      assert.equal(fallbackToSecond.headers.get('Vary'), 'Accept-Language');
      assert.equal(fallbackToSecond.headers.get('ETag'), '"p-es-es-419"');
      assert.ok((await fallbackToSecond.text()).includes('privacy-es'));

      // HEAD preserves headers and sends empty body
      const headEs = await worker.fetch(
        new Request('https://solpbc.org/privacy', { method: 'HEAD', headers: { 'Accept-Language': 'es-MX' } }),
        env,
        ctx
      );
      assert.equal(headEs.status, 200);
      assert.equal(headEs.headers.get('Content-Language'), 'es-419');
      assert.equal(headEs.headers.get('Vary'), 'Accept-Language');
      assert.equal(await headEs.text(), '');

      // ETag If-None-Match 304 and cross-locale isolation
      const notMod = await worker.fetch(
        new Request('https://solpbc.org/privacy', {
          headers: { 'Accept-Language': 'es-419', 'If-None-Match': '"p-es-es-419"' },
        }),
        env,
        ctx
      );
      assert.equal(notMod.status, 304);
      assert.equal(notMod.headers.get('Vary'), 'Accept-Language');

      const cross = await worker.fetch(
        new Request('https://solpbc.org/privacy', {
          headers: { 'Accept-Language': 'es-419', 'If-None-Match': '"p-en-en"' },
        }),
        env,
        ctx
      );
      assert.equal(cross.status, 200);

      // Explicit translated /es-419/privacy returns Content-Language: es-419 and NO Vary
      const expEs = await worker.fetch(
        new Request('https://solpbc.org/es-419/privacy', { headers: { 'Accept-Language': 'en' } }),
        env,
        ctx
      );
      assert.equal(expEs.status, 200);
      assert.equal(expEs.headers.get('Content-Language'), 'es-419');
      assert.equal(expEs.headers.get('Vary'), null);

      // Explicit untranslated /fr/privacy returns Content-Language: en and NO Vary
      const expFr = await worker.fetch(
        new Request('https://solpbc.org/fr/privacy', { headers: { 'Accept-Language': 'es-419' } }),
        env,
        ctx
      );
      assert.equal(expFr.status, 200);
      assert.equal(expFr.headers.get('Content-Language'), 'en');
      assert.equal(expFr.headers.get('Vary'), null);
    } finally {
      cleanup();
    }
  }
});

const MIGRATED_SOLSTONE_BLOG_SLUGS = [
  'bring-your-life-into-your-journal',
  'see-a-journal-from-the-inside',
  'features-galore',
  'how-your-journal-checks-our-machine',
  'telling-your-journal-its-wrong',
  'setup-screens-and-calendars',
  'releases-in-two-weeks',
  'confidential-processing-is-open',
  'solstone-in-the-app-stores',
  'your-agents-can-work-from-your-journal',
  'v2-is-out',
  'a-preview-of-v2',
  'two-weeks-all-rust-no-python',
  'eleven-releases-then-we-stopped',
  'two-weeks-of-solstone',
  'sol-keeps-a-journal',
  'on-your-side',
  'your-journal-on-your-device',
];

const STAYING_COMPANY_BLOG_SLUGS = [
  'a-constraint-not-a-promise',
  'ever-stronger',
  'rooks-riding-thermals',
  'how-a-company-of-one-ships-everywhere',
];

test('worker permanently 301-redirects all 18 migrated solstone blog slugs and leaves company blog untouched', async () => {
  const { worker, cleanup } = await loadMultiLocaleWorker();
  try {
    const assetEntries = {
      '/404': { body: '<html lang="en">404</html>' },
      '/blog/': { body: '<html>blog index</html>' },
      '/blog/feed.xml': { body: '<feed/>', type: 'application/xml' },
      '/blog/posts.json': { body: '[]', type: 'application/json' },
      '/static/journal-rust-conversion.png': { body: 'png', type: 'image/png' },
    };
    for (const slug of STAYING_COMPANY_BLOG_SLUGS) {
      assetEntries[`/blog/${slug}/`] = { body: `<html>${slug}</html>` };
    }
    const env = { ASSETS: makeMockAssets(assetEntries) };
    const ctx = { waitUntil() {} };

    for (const slug of MIGRATED_SOLSTONE_BLOG_SLUGS) {
      const cases = [
        [`/blog/${slug}`, `https://solstone.app/blog/${slug}/`],
        [`/blog/${slug}/`, `https://solstone.app/blog/${slug}/`],
        [`/blog/${slug}/index.html`, `https://solstone.app/blog/${slug}/`],
        [`/blog/${slug}?utm_source=test&a=1`, `https://solstone.app/blog/${slug}/?utm_source=test&a=1`],
        [`/blog/${slug}/images/abc123.png?v=2`, `https://solstone.app/blog/${slug}/images/abc123.png?v=2`],
        [`/blog/${slug}//images/abc123.png`, `https://solstone.app/blog/${slug}/images/abc123.png`],
        [`/blog/${slug}///`, `https://solstone.app/blog/${slug}/`],
      ];
      for (const [path, expected] of cases) {
        const res = await worker.fetch(new Request(`https://solpbc.org${path}`), env, ctx);
        assert.equal(res.status, 301, path);
        assert.equal(res.headers.get('Location'), expected, path);
      }

      const head = await worker.fetch(
        new Request(`https://solpbc.org/blog/${slug}/?q=1`, { method: 'HEAD' }),
        env,
        ctx
      );
      assert.equal(head.status, 301, `HEAD /blog/${slug}/`);
      assert.equal(head.headers.get('Location'), `https://solstone.app/blog/${slug}/?q=1`);

      for (const method of ['POST', 'DELETE']) {
        const bad = await worker.fetch(
          new Request(`https://solpbc.org/blog/${slug}/`, { method }),
          env,
          ctx
        );
        assert.equal(bad.status, 405, `${method} /blog/${slug}/`);
        assert.equal(bad.headers.get('Allow'), 'GET, HEAD');
      }
    }

    // Negative controls: staying posts, lookalike prefix/suffix slugs, index, feed, manifest, legacy static image
    for (const path of [
      '/blog/',
      '/blog/feed.xml',
      '/blog/posts.json',
      '/static/journal-rust-conversion.png',
      ...STAYING_COMPANY_BLOG_SLUGS.map((s) => `/blog/${s}/`),
    ]) {
      const res = await worker.fetch(new Request(`https://solpbc.org${path}`), env, ctx);
      assert.equal(res.status, 200, `must not redirect ${path}`);
      assert.equal(res.headers.get('Location'), null, `must not set Location for ${path}`);
    }

    for (const lookalike of ['/blog/v2-is-out-again/', '/blog/v2-is-ou/']) {
      const res = await worker.fetch(new Request(`https://solpbc.org${lookalike}`), env, ctx);
      assert.equal(res.status, 404, `lookalike must not redirect: ${lookalike}`);
      assert.equal(res.headers.get('Location'), null, `lookalike must not set Location: ${lookalike}`);
    }
  } finally {
    cleanup();
  }
});

test('migrated solstone blog directories stay absent from public/blog so worker redirects answer first', () => {
  const posts = JSON.parse(readFileSync(join(ROOT, 'public/blog/posts.json'), 'utf8'));
  const slugs = new Set(posts.map((p) => p.slug));
  for (const slug of MIGRATED_SOLSTONE_BLOG_SLUGS) {
    assert.equal(
      existsSync(join(ROOT, 'public/blog', slug)),
      false,
      `public/blog/${slug} must stay absent so static assets do not shadow the 301 redirect`,
    );
    assert.equal(slugs.has(slug), false, `posts.json must not carry migrated slug ${slug}`);
  }
  assert.equal(
    existsSync(join(ROOT, 'public/static/journal-rust-conversion.png')),
    true,
    'public/static/journal-rust-conversion.png must remain live for external hotlinks',
  );
  assert.equal(
    existsSync(join(ROOT, 'public/blog/a-constraint-not-a-promise/index.html')),
    true,
    'public/blog/a-constraint-not-a-promise/index.html must remain live',
  );
});
