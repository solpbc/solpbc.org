import test from 'node:test';
import assert from 'node:assert/strict';
import { badgeGeometry, buildPages, inlineHTML, escapeHTML, cssString } from './render-pages.mjs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render } from '../i18n/generated/esm/solpbc-org/api.mjs';

test('a translation can move links and all surrounding words', () => {
  const slots = [{open:'<a href="/one">',close:'</a>'},{open:'<strong>',close:'</strong>'}];
  assert.equal(inlineHTML('[2]last[/2], then [1]first[/1] & more',slots), '<strong>last</strong>, then <a href="/one">first</a> &amp; more');
});
test('catalog characters never become markup or attributes', () => {
  assert.equal(inlineHTML('<script>alert("x")</script>'), '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;');
  assert.equal(escapeHTML('" onload="x <&'), '&quot; onload=&quot;x &lt;&amp;');
  assert.equal(inlineHTML('[1]<img src=x onerror=x>[/1]',[{open:'<a href="/">',close:'</a>'}]),'<a href="/">&lt;img src=x onerror=x&gt;</a>');
});
test('CSS strings escape quotes, controls and style terminators', () => {
  assert.equal(cssString('"\\\n</style>'), '"\\22 \\5c \\a \\3c /style>"');
});
test('missing, repeated, unknown and crossed inline markers refuse', () => {
  const slots=[{open:'<a href="/">',close:'</a>'},{open:'<strong>',close:'</strong>'}];
  for(const text of ['[1]x[/1]','[1]x[/1][1]y[/1][2]z[/2]','[3]x[/3]','[1][2]x[/1][/2]']) assert.throws(()=>inlineHTML(text,slots));
  assert.throws(()=>inlineHTML('[1]x[/1]',[{open:'<script>',close:'</script>'}]));
});
test('missing message and missing typed argument refuse the build', () => {
  const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
  assert.throws(()=>buildPages(root,(_locale,id)=>render('en-US',id,[],{useIsolating:false})),/Missing argument/);
  assert.throws(()=>render('en-US','solpbc.site.noSuchMessage',[]),/Unknown message/);
});
test('script strings serialize quotes, newlines and closing script tags', () => {
  const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
  const injected='\'"\\\n</script>\u2028';
  const pages=buildPages(root,(locale,id,args,options)=>id==='solpbc.site.brands.copyfailed'?injected:render(locale,id,args,options));
  assert.ok(pages.get('public/brands/brand.js').includes(JSON.stringify(injected).replace(/</g,'\\u003c').replace(/\u2028/g,'\\u2028')));
});

test('non-English pages with a privacy link include the escaped English-policy notice until privacy is translated; en-US omits it', () => {
  const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
  const enPages=buildPages(root,render,'en-US',{privacyLocales:['en-US']});
  for(const [name,html] of enPages){
    if(name.endsWith('.html')) assert.ok(!html.includes('english-notice'),`${name} should omit notice in en-US`);
  }
  const sentinel='notice <tag> & support.solstone.app';
  const stubRender=(_locale,id,args,options)=>id==='solpbc.site.chrome.english.notice'?sentinel:render('en-US',id,args,options);
  for(const prefixed of [false,true]){
    const nonEn=buildPages(root,stubRender,'de',{privacyLocales:['en-US'],prefixed});
    for(const name of ['public/index.html','public/brands/index.html','public/contact/index.html','public/contact/thanks/index.html']){
      assert.ok(nonEn.get(name).includes('notice &lt;tag&gt; &amp; support.solstone.app'),`${name} (prefixed=${prefixed}) missing notice`);
    }
    assert.ok(!nonEn.get('public/404.html').includes('english-notice'),'404.html should omit notice');
  }
  // Once a locale has a privacy translation, english-notice is suppressed on both bare and prefixed pages,
  // while untranslated locales keep it.
  for(const prefixed of [false,true]){
    const deTranslated=buildPages(root,stubRender,'de',{privacyLocales:['en-US','de'],prefixed});
    for(const name of ['public/index.html','public/brands/index.html','public/contact/index.html','public/contact/thanks/index.html']){
      assert.ok(!deTranslated.get(name).includes('english-notice'),`${name} (prefixed=${prefixed}) should omit notice once privacy is translated`);
    }
    const frUntranslated=buildPages(root,stubRender,'fr',{privacyLocales:['en-US','de'],prefixed});
    for(const name of ['public/index.html','public/brands/index.html','public/contact/index.html','public/contact/thanks/index.html']){
      assert.ok(frUntranslated.get(name).includes('notice &lt;tag&gt; &amp; support.solstone.app'),`fr ${name} (prefixed=${prefixed}) should keep notice`);
    }
  }
});

test('single-locale build hides language picker and hreflang tags', () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const pages = buildPages(root, render, 'en-US', { packagedLocales: ['en-US'] });
  const home = pages.get('public/index.html');
  assert.ok(!home.includes('class="lang-picker"'));
  assert.ok(!home.includes('rel="alternate" hreflang='));
  assert.ok(!pages.get('public/404.html').includes('rel="canonical"'));
});

test('multi-locale build emits canonical, hreflang, picker, and scoped link rewriting', () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const ten = ['de', 'en-US', 'es-419', 'fr', 'hi', 'it', 'my', 'te', 'th', 'zh-Hans'];
  const stubRender = (_locale, id, args, options) => render('en-US', id, args, options);

  // Bare English
  const bareEn = buildPages(root, stubRender, 'en-US', { packagedLocales: ten, prefixed: false });
  const bareHome = bareEn.get('public/index.html');
  assert.ok(bareHome.includes('<html lang="en" dir="ltr">'));
  assert.ok(bareHome.includes('<link rel="canonical" href="https://solpbc.org/">'));
  assert.ok(bareHome.includes('<link rel="alternate" hreflang="en" href="https://solpbc.org/">'));
  assert.ok(bareHome.includes('<link rel="alternate" hreflang="x-default" href="https://solpbc.org/">'));
  assert.ok(bareHome.includes('<link rel="alternate" hreflang="es" href="https://solpbc.org/es-419/">'));
  assert.ok(!bareHome.includes('hreflang="es-419"'));
  assert.ok(bareHome.includes('<link rel="alternate" hreflang="zh-Hans" href="https://solpbc.org/zh-hans/">'));
  assert.ok(!bareHome.includes('rel="alternate" hreflang="en" href="https://solpbc.org/en/"'));
  assert.ok(bareHome.includes('class="lang-picker"'));
  assert.ok(!bareHome.includes('class="lang-picker-auto"'));
  assert.ok(bareHome.includes('href="/en/" lang="en" hreflang="en" aria-current="true"'));
  assert.ok(bareHome.includes('<a href="/contact">'));
  assert.equal((bareHome.match(/rel="alternate" hreflang=/g) || []).length, 11);
  const manualSentinel = 'sentinel-manual-copy';
  const sentinelPages = buildPages(
    root,
    (_locale, id, args, options) => (
      id === 'solpbc.site.brands.copy' && args.some(([k, v]) => k === 'state' && v === 'manual')
        ? manualSentinel
        : render('en-US', id, args, options)
    ),
    'en-US',
    { packagedLocales: ten, prefixed: false },
  );
  assert.match(
    sentinelPages.get('public/brands/index.html'),
    new RegExp(`\\.swatch\\s+\\.chip\\[data-state="manual"\\]::after\\s*\\{[^}]*content:\\s*${cssString(manualSentinel).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`),
  );

  // Explicit /en/ escape hatch: canonical -> bare, NO hreflang, prefixed internal links, browser-language reset
  const expEn = buildPages(root, stubRender, 'en-US', { packagedLocales: ten, privacyLocales: ['en-US'], prefixed: true });
  const expEnHome = expEn.get('public/index.html');
  assert.ok(expEnHome.includes('<link rel="canonical" href="https://solpbc.org/">'));
  assert.ok(!expEnHome.includes('rel="alternate" hreflang='));
  assert.ok(expEnHome.includes('class="lang-picker-auto"'));
  assert.ok(expEnHome.includes('href="/en/" lang="en" hreflang="en" aria-current="page"'));
  assert.ok(expEnHome.includes('<a href="/en/contact">'));
  assert.ok(expEnHome.includes('<a href="/en/privacy">'));
  assert.ok(expEnHome.includes('<a href="/articles">'));
  assert.ok(expEnHome.includes('<a href="/bylaws">'));
  assert.ok(expEnHome.includes('<a href="/blog/">'));
  assert.ok(expEnHome.includes('href="/static/mark.svg"'));
  assert.ok(expEnHome.includes('src="/static/pbc-wordmark.svg"'));
  assert.ok(expEnHome.includes('href="/20261537456.pdf"'));
  assert.ok(expEn.get('public/contact/index.html').includes('action="/api/contact?lang=en"'));
  assert.ok(expEn.get('public/contact/index.html').includes('src="/contact/contact.js"'));

  // Explicit /de/
  const expDe = buildPages(root, stubRender, 'de', { packagedLocales: ten, prefixed: true });
  const expDeHome = expDe.get('public/index.html');
  assert.ok(expDeHome.includes('<html lang="de" dir="ltr">'));
  assert.ok(expDeHome.includes('<link rel="canonical" href="https://solpbc.org/de/">'));
  assert.ok(expDeHome.includes('<meta property="og:url" content="https://solpbc.org/de/">'));
  assert.equal((expDeHome.match(/rel="alternate" hreflang=/g) || []).length, 11);
  assert.ok(expDe.get('public/brands/index.html').includes('src="/de/brands/brand.js"'));
  assert.ok(expDe.get('public/brands/index.html').includes('<a href="/de/contact">'));
  assert.ok(expDe.get('public/brands/index.html').includes('href="/brands/assets/sol-pbc.zip"'));
  assert.ok(expDe.get('public/contact/index.html').includes('src="/de/contact/contact.js"'));
  assert.ok(expDe.get('public/contact/index.html').includes('action="/api/contact?lang=de"'));

  // Bare auto-negotiated /de/ keeps internal links bare but uses localized JS and honest canonical
  const autoDe = buildPages(root, stubRender, 'de', { packagedLocales: ten, prefixed: false });
  assert.ok(autoDe.get('public/index.html').includes('<link rel="canonical" href="https://solpbc.org/de/">'));
  assert.ok(autoDe.get('public/index.html').includes('<a href="/contact">'));
  assert.ok(!autoDe.get('public/index.html').includes('class="lang-picker-auto"'));
  assert.ok(autoDe.get('public/contact/index.html').includes('src="/de/contact/contact.js"'));
  assert.ok(autoDe.get('public/contact/index.html').includes('action="/api/contact"'));
  assert.ok(!autoDe.get('public/contact/index.html').includes('?lang=de'));

  // noindex pages never emit hreflang; 404 picker targets locale home pages, not /<slug>/404
  assert.ok(!expDe.get('public/contact/thanks/index.html').includes('rel="alternate" hreflang='));
  assert.ok(!expDe.get('public/404.html').includes('rel="alternate" hreflang='));
  assert.ok(!expDe.get('public/404.html').includes('rel="canonical"'));
  assert.ok(!expDe.get('public/404.html').includes('href="/th/404"'));
  assert.ok(expDe.get('public/404.html').includes('href="/th/" lang="th" hreflang="th"'));

  // Worker template embeds exact ordered PACKAGED_LOCALES
  assert.ok(bareEn.get('worker.js').includes('["en-US","de","es-419","fr","hi","it","my","te","th","zh-Hans"]'));
});

test('a readme badge keeps its English artwork and widens for a longer translated word', () => {
  const words = { 'solpbc.site.brands.opensource': 'open source', 'solpbc.site.brands.social': 'social' };
  const longer = { ...words, 'solpbc.site.brands.opensource': 'código abierto' };
  const english = badgeGeometry('social', (id) => words[id]);
  assert.deepEqual(english, { left: 88, right: 68, total: 156, seam: 87.5, leftText: 44, rightText: 121, shown: 188 });
  const spanish = badgeGeometry('social', (id, source) => (source ? words : longer)[id]);
  assert.ok(spanish.left > english.left);
  assert.equal(spanish.total, spanish.left + spanish.right);
  assert.equal(spanish.right, english.right);
});

test('a readme badge sizes full-width kana and Hangul syllables at full-width metrics', () => {
  const words = { 'solpbc.site.brands.opensource': 'open source', 'solpbc.site.brands.social': 'social' };
  const kana = { 'solpbc.site.brands.opensource': 'オープンソース', 'solpbc.site.brands.social': 'ソーシャル' };
  const hangul = { 'solpbc.site.brands.opensource': '오픈 소스', 'solpbc.site.brands.social': '소셜' };
  const english = badgeGeometry('social', (id) => words[id]);
  const ja = badgeGeometry('social', (id, source) => (source ? words : kana)[id]);
  const ko = badgeGeometry('social', (id, source) => (source ? words : hangul)[id]);
  // 7 full-width kana + prolonged sound mark exceed English "open source" width.
  assert.ok(ja.left > english.left, `expected ja.left (${ja.left}) > english.left (${english.left})`);
  // 4 Hangul syllables + space stay compact rather than expanding into decomposed jamo.
  assert.ok(ko.left < english.left, `expected ko.left (${ko.left}) < english.left (${english.left})`);
  assert.ok(ko.left >= 60, `expected ko.left (${ko.left}) to keep panel padding`);
});
