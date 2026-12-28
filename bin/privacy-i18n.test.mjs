// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDist } from './build-dist.mjs';
import {
  getPrivacyStatus,
  importPrivacyLocale,
  parsePrivacyHtml,
  renderInlineSlots,
  renderPlainValue,
  renderPrivacyPage,
  toPublicRow,
  validatePrivacyManifestAndFiles,
  verifyLiveOrigin,
  verifyPrivacyHtml,
  writePrivacyLocalesManifest,
} from './privacy-i18n.mjs';
import { render } from '../i18n/generated/esm/solpbc-org/api.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeTempRepo() {
  const dir = mkdtempSync(join(tmpdir(), 'solpbc-privacy-test-'));
  for (const rel of ['bin', 'public', 'i18n', 'worker.js']) {
    cpSync(join(ROOT, rel), join(dir, rel), {
      recursive: true,
      filter: (src) => src !== join(ROOT, 'i18n/privacy'),
    });
  }
  // Each test imports its own locales, regardless of which translations have shipped.
  writePrivacyLocalesManifest(dir, []);
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function makeTranslatedRows(doc, prefix = 'TR', keepEnglishIds = new Set()) {
  return doc.blocks.map((block) => {
    const row = toPublicRow(block);
    if (keepEnglishIds.has(block.id)) {
      row.tr = block.en;
    } else if (block.tag === 'title' || block.tag === 'meta' || block.tag === 'aria-label') {
      row.tr = `${prefix}: ${block.en}`;
    } else {
      row.tr = `${prefix}: ${block.en}`;
    }
    return row;
  });
}

test('extract parses public/privacy.html structurally, excludes dated tbody rows, and handles multi-line + entities', () => {
  const html = readFileSync(join(ROOT, 'public/privacy.html'), 'utf8');
  const doc = parsePrivacyHtml(html);

  assert.ok(doc.blocks.length > 0);
  assert.ok(doc.anchors.length > 0);
  assert.ok(doc.datedRows.length > 0);

  // Page-level blocks exist with fixed IDs
  const byId = new Map(doc.blocks.map((b) => [b.id, b]));
  for (const fixedId of [
    'privacy.meta.title',
    'privacy.meta.description',
    'privacy.page.h1',
    'privacy.page.updated',
    'privacy.ui.heading-link',
  ]) {
    assert.ok(byId.has(fixedId), `missing fixed block ${fixedId}`);
  }

  // Only the 5 non-heading block classes carry "section"
  for (const block of doc.blocks) {
    const row = toPublicRow(block);
    const expectSection =
      block.id === 'privacy.meta.title' ||
      block.id === 'privacy.meta.description' ||
      block.id === 'privacy.page.updated' ||
      block.id === 'privacy.ui.heading-link' ||
      block.id.startsWith('privacy.closing.');
    assert.equal(Boolean(row.section), expectSection, `unexpected section presence on ${block.id}`);
  }

  // Dated tbody rows are not emitted as translatable blocks
  assert.ok(!doc.blocks.some((b) => /^\d{4}-\d{2}-\d{2}$/.test(b.en)));

  // Multi-line block + HTML entities normalize cleanly to single-line decoded UTF-8
  const multiFixture = `<!DOCTYPE html>
<html lang="en"><head>
<title>Test &amp; Title</title>
<meta name="description" content="Desc &quot;quoted&quot; &amp; clean.">
<link rel="canonical" href="https://solpbc.org/privacy">
<style>body{}</style></head><body>
<nav><a href="/">sol pbc</a></nav>
<h1>Policy</h1>
<p class="updated"><strong>sol pbc</strong> · updated</p>
<div class="content">
<h2 id="sec-one">Section One<a href="#sec-one" class="heading-link" aria-label="link to this section">#</a></h2>
<p>
  Line one with &amp; entity
  and <strong><a href="/contact">nested &quot;link&quot;</a></strong>
  plus &#39;apostrophe&#39;.
</p>
<div class="table-scroll" tabindex="0"><table>
<thead><tr><th>Col A</th><th>Col B</th></tr></thead>
<tbody>
<tr><td>Row 1</td><td>Same value</td></tr>
<tr><td>Row 2</td><td>Same value</td></tr>
</tbody></table></div>
<h3 id="changelog">Recent changes<a href="#changelog" class="heading-link" aria-label="link to this section">#</a></h3>
<div class="table-scroll" tabindex="0"><table class="dated">
<thead><tr><th>Date</th><th>Change</th></tr></thead>
<tbody><tr><td>2026-01-01</td><td>Initial.</td></tr></tbody>
</table></div>
<hr>
<p><em>Closing <a href="/contact">note</a>.</em></p>
</div>
<footer><a href="/">← solpbc.org</a><p class="copyright">© 2026</p></footer>
</body></html>`;

  const parsed = parsePrivacyHtml(multiFixture);
  assert.equal(parsed.blocks[0].en, 'Test & Title');
  assert.equal(parsed.blocks[1].en, 'Desc "quoted" & clean.');
  const multiP = parsed.blocks.find((b) => b.tag === 'p' && b.id.startsWith('privacy.sec-one.p.'));
  assert.ok(multiP, 'expected sec-one paragraph');
  assert.ok(!/[\r\n]/.test(multiP.en), 'multi-line paragraph must normalize to single line');
  assert.equal(
    multiP.en,
    'Line one with & entity and { $slot-1 }{ $slot-2 }nested "link"{ $slot-3 }{ $slot-4 } plus \'apostrophe\'.'
  );
  // Duplicate identical cells disambiguate cleanly (.2)
  const sameCells = parsed.blocks.filter((b) => b.en === 'Same value');
  assert.equal(sameCells.length, 2);
  assert.equal(sameCells[1].id, `${sameCells[0].id}.2`);

  // Inserting a sibling block does not shift untouched blocks' IDs
  const withInserted = multiFixture.replace(
    '</h2>',
    '</h2>\n<p>Brand new sibling paragraph.</p>'
  );
  const parsedWithInserted = parsePrivacyHtml(withInserted);
  assert.ok(parsedWithInserted.blocks.some((b) => b.id === multiP.id && b.en === multiP.en));

  // Unrecognized inline tag or bare text inside .content throws loudly
  assert.throws(
    () => parsePrivacyHtml(multiFixture.replace('Line one', '<code>Line</code> one')),
    /unsupported inline tag/
  );
  assert.throws(
    () => parsePrivacyHtml(multiFixture.replace('</h2>', '</h2>\nBare text outside block')),
    /unexpected bare text/
  );
});

test('inline and attribute rendering escapes safely, supports nested/reordered tags, and rejects malformed or crossed slots', () => {
  const nestedBlock = {
    id: 'test.nested',
    slots: { 'slot-1': '[1]', 'slot-2': '[2]', 'slot-3': '[3]', 'slot-4': '[4]' },
    tags: ['<strong>', '<a href="https://solstone.app">', '</a>', '</strong>'],
  };
  assert.equal(
    renderInlineSlots('Prefix { $slot-1 }{ $slot-2 }solstone & <ok>{ $slot-3 }{ $slot-4 } "end"', nestedBlock),
    'Prefix <strong><a href="https://solstone.app">solstone &amp; &lt;ok&gt;</a></strong> &quot;end&quot;'
  );

  const siblingLinks = {
    id: 'test.siblings',
    slots: { 'slot-1': '[1]', 'slot-2': '[2]', 'slot-3': '[3]', 'slot-4': '[4]' },
    tags: ['<a href="#first">', '</a>', '<a href="#second">', '</a>'],
  };
  // Reordering sibling spans is allowed
  assert.equal(
    renderInlineSlots('{ $slot-3 }Second{ $slot-4 }, then { $slot-1 }First{ $slot-2 }', siblingLinks),
    '<a href="#second">Second</a>, then <a href="#first">First</a>'
  );
  // Crossed slots sharing the SAME tag name (<a>) must be refused
  assert.throws(
    () => renderInlineSlots('{ $slot-1 }A{ $slot-4 } { $slot-3 }B{ $slot-2 }', siblingLinks),
    /crossed or unbalanced/
  );
  // Missing, repeated, unknown, malformed, bidi, newline, empty, disallowed tag all refuse
  assert.throws(() => renderInlineSlots('{ $slot-1 }A{ $slot-2 }', siblingLinks), /missing slot/);
  assert.throws(
    () => renderInlineSlots('{ $slot-1 }A{ $slot-2 }{ $slot-1 }B{ $slot-2 }{ $slot-3 }C{ $slot-4 }', siblingLinks),
    /repeated slot/
  );
  assert.throws(() => renderInlineSlots('{ $slot-9 }A', siblingLinks), /unknown slot/);
  assert.throws(() => renderInlineSlots('{ $slot-1}A', siblingLinks), /malformed slot/);
  assert.throws(() => renderInlineSlots('ok\u2068x\u2069', { id: 'b', slots: {}, tags: [] }), /bidi/);
  assert.throws(() => renderInlineSlots('line1\nline2', { id: 'b', slots: {}, tags: [] }), /single-line/);
  assert.throws(() => renderInlineSlots('   ', { id: 'b', slots: {}, tags: [] }), /non-empty/);
  assert.throws(
    () => renderInlineSlots('{ $slot-1 }x{ $slot-2 }', { id: 'b', slots: { 'slot-1': '[1]', 'slot-2': '[2]' }, tags: ['<script>', '</script>'] }),
    /disallowed tag/
  );
  // Nested <a> tags are rejected (HTML5 forbids interactive links inside links)
  assert.throws(
    () =>
      renderInlineSlots('{ $slot-1 }outer { $slot-3 }inner{ $slot-4 }{ $slot-2 }', {
        id: 'nested-a',
        slots: { 'slot-1': '[1]', 'slot-2': '[2]', 'slot-3': '[3]', 'slot-4': '[4]' },
        tags: ['<a href="#one">', '</a>', '<a href="#two">', '</a>'],
      }),
    /nested <a>/
  );

  // Attribute / plain-text escaping and <title> round-trip with escaped angle brackets
  assert.equal(
    renderPlainValue('Title "quoted" & <tag>', { id: 'privacy.meta.title' }),
    'Title &quot;quoted&quot; &amp; &lt;tag&gt;'
  );
  const { dir: titleDir, cleanup: titleCleanup } = makeTempRepo();
  try {
    const origHtml = readFileSync(join(titleDir, 'public/privacy.html'), 'utf8');
    const origDoc = parsePrivacyHtml(origHtml);
    const titleRows = makeTranslatedRows(origDoc, 'ES').map((r) =>
      r.id === 'privacy.meta.title' ? { ...r, tr: 'privacy <policy> — sol pbc' } : r
    );
    const { html: renderedTitle } = renderPrivacyPage(titleDir, render, 'es-419', {
      englishDoc: origDoc,
      privacyLocales: ['en-US', 'es-419'],
      prefixed: true,
      rowsById: new Map(titleRows.map((r) => [r.id, r])),
    });
    assert.ok(renderedTitle.includes('<title>privacy &lt;policy&gt; — sol pbc</title>'));
    assert.deepEqual(verifyPrivacyHtml(renderedTitle, 'es-419', titleRows, origDoc, { prefixed: true }), []);
  } finally {
    titleCleanup();
  }

  // Piped stdout extract flushes all 250 lines cleanly without truncation
  const pipedOut = execFileSync(process.execPath, [join(ROOT, 'bin/privacy-i18n.mjs'), 'extract'], {
    cwd: ROOT,
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
  });
  const pipedRows = pipedOut.trim().split('\n').map((line) => JSON.parse(line));
  const liveDoc = parsePrivacyHtml(readFileSync(join(ROOT, 'public/privacy.html'), 'utf8'));
  assert.equal(pipedRows.length, liveDoc.blocks.length);
  assert.equal(pipedRows[pipedRows.length - 1].id, liveDoc.blocks[liveDoc.blocks.length - 1].id);

  // Unknown flags on check, extract, and status fail closed (no silent non-strict fallback)
  for (const args of [['check', '--strcit'], ['extract', '--bogus'], ['status', '--bogus']]) {
    assert.throws(
      () => execFileSync(process.execPath, [join(ROOT, 'bin/privacy-i18n.mjs'), ...args], { cwd: ROOT, stdio: 'pipe' }),
      `expected unknown flag rejection for ${args.join(' ')}`
    );
  }
});

test('per-block staleness fallback preserves untouched translations, adds lang="en" without dropping id/class, and handles deliberate English', () => {
  const { dir, cleanup } = makeTempRepo();
  try {
    const origHtml = readFileSync(join(dir, 'public/privacy.html'), 'utf8');
    const origDoc = parsePrivacyHtml(origHtml);

    // Pick a deliberate English block (held for founder)
    const heldBlock = origDoc.blocks.find((b) => b.id.startsWith('privacy.covenants.p.'));
    assert.ok(heldBlock);
    const rows = makeTranslatedRows(origDoc, 'ES', new Set([heldBlock.id]));
    const rowsById = new Map(rows.map((r) => [r.id, r]));

    // 1. Mutate English: edit <p class="updated">, change ONLY href on fixed-ID <p id="retention">
    //    (keeping id/en/slots identical while tags changes), insert a brand new paragraph,
    //    and delete one <li> bullet under #short-version.
    let editedHtml = origHtml.replace('last updated: ', 'last updated: TEST ');
    const origRetention = origDoc.blocks.find((b) => b.id === 'privacy.retention');
    assert.ok(origRetention);
    editedHtml = editedHtml.replace(
      'apart from what <a href="#outlast">outlasts a deletion</a>.</p>',
      'apart from what <a href="#your-rights">outlasts a deletion</a>.</p>'
    );
    editedHtml = editedHtml.replace(
      '<h2 id="who-we-are">',
      '<p>Newly added English notice.</p>\n            <h2 id="who-we-are">'
    );
    const bulletMatch = /<li><strong>Notifications from your journal[\s\S]*?<\/li>\n/.exec(editedHtml);
    assert.ok(bulletMatch, 'expected bullet to delete');
    editedHtml = editedHtml.replace(bulletMatch[0], '');
    const editedDoc = parsePrivacyHtml(editedHtml);
    assert.equal(editedDoc.blocks.length, origDoc.blocks.length); // +1 added, -1 deleted

    // Confirm #retention kept identical id, en, and slots while only tags changed
    const editedRetention = editedDoc.blocks.find((b) => b.id === 'privacy.retention');
    assert.equal(editedRetention.en, origRetention.en);
    assert.deepEqual(editedRetention.slots, origRetention.slots);
    assert.notDeepEqual(editedRetention.tags, origRetention.tags);

    const { html: rendered, stats } = renderPrivacyPage(dir, render, 'es-419', {
      englishDoc: editedDoc,
      privacyLocales: ['en-US', 'es-419'],
      prefixed: true,
      rowsById,
    });

    // Changed/added blocks fell back to English with lang="en", preserving class/id attributes
    assert.ok(rendered.includes('<p class="updated" lang="en"><strong>sol pbc</strong> · solpbc.org · last updated: TEST '));
    assert.ok(rendered.includes('<p id="retention" lang="en"><strong>How long we keep each record.</strong>'));
    assert.ok(rendered.includes('<a href="#your-rights">outlasts a deletion</a>'));
    assert.ok(rendered.includes('<p lang="en">Newly added English notice.</p>'));
    // Deliberate English block also rendered in English with lang="en"
    assert.ok(rendered.includes(`<p lang="en">${renderInlineSlots(heldBlock.en, heldBlock)}</p>`));
    // Unchanged blocks remained translated
    assert.ok(rendered.includes('ES: The short version'));
    // Deleted bullet is absent from rendered output
    assert.ok(!rendered.includes('push services that carry them never see what one says'));
    // Dated tbody carries lang="en" and exact English rows
    assert.ok(rendered.includes('<tbody lang="en">'));
    assert.equal(stats.keptEnglish, 1);
    assert.equal(stats.fallbackEnglish, 3);
    assert.equal(stats.translated, editedDoc.blocks.length - 4);

    // Exact ordered anchors match edited English source
    const reParsed = parsePrivacyHtml(rendered);
    assert.deepEqual(reParsed.anchors, editedDoc.anchors);
    assert.deepEqual(reParsed.datedRows, editedDoc.datedRows);
  } finally {
    cleanup();
  }
});

test('import, check, check --strict, status, preview, verify, and check-pages (without I18N_CATALOG) work end-to-end', async () => {
  const { dir, cleanup } = makeTempRepo();
  try {
    const html = readFileSync(join(dir, 'public/privacy.html'), 'utf8');
    const doc = parsePrivacyHtml(html);
    const heldBlock = doc.blocks.find((b) => b.id.startsWith('privacy.short-version.li.'));
    const goodRows = makeTranslatedRows(doc, 'ES', new Set([heldBlock.id]));
    const goodPath = join(dir, 'es-419-good.jsonl');
    writeFileSync(goodPath, goodRows.map((r) => JSON.stringify(r)).join('\n') + '\n');

    // Refusal cases leave tracked files untouched
    assert.throws(() => importPrivacyLocale(dir, 'en-US', goodPath), /Not a packaged translated language/);
    assert.throws(() => importPrivacyLocale(dir, 'zz-ZZ', goodPath), /Not a packaged translated language/);

    const missingPath = join(dir, 'missing.jsonl');
    writeFileSync(missingPath, goodRows.slice(1).map((r) => JSON.stringify(r)).join('\n') + '\n');
    assert.throws(() => importPrivacyLocale(dir, 'es-419', missingPath), /Missing 1 block/);

    const extraPath = join(dir, 'extra.jsonl');
    writeFileSync(
      extraPath,
      [...goodRows, { ...goodRows[0], id: 'privacy.bogus' }].map((r) => JSON.stringify(r)).join('\n') + '\n'
    );
    assert.throws(() => importPrivacyLocale(dir, 'es-419', extraPath), /Extra block id/);

    const badEnPath = join(dir, 'bad-en.jsonl');
    const badEnRows = goodRows.map((r, i) => (i === 0 ? { ...r, en: 'Changed English' } : r));
    writeFileSync(badEnPath, badEnRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
    assert.throws(() => importPrivacyLocale(dir, 'es-419', badEnPath), /English changed/);

    const emptyTrPath = join(dir, 'empty-tr.jsonl');
    const emptyTrRows = goodRows.map((r, i) => (i === 0 ? { ...r, tr: '   ' } : r));
    writeFileSync(emptyTrPath, emptyTrRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
    assert.throws(() => importPrivacyLocale(dir, 'es-419', emptyTrPath), /empty tr/);

    const bidiTrPath = join(dir, 'bidi-tr.jsonl');
    const bidiTrRows = goodRows.map((r, i) => (i === 0 ? { ...r, tr: 'hola \u2068sol\u2069' } : r));
    writeFileSync(bidiTrPath, bidiTrRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
    assert.throws(() => importPrivacyLocale(dir, 'es-419', bidiTrPath), /bidi/);

    // Verify tracked manifest stayed clean after all refusals
    assert.deepEqual(validatePrivacyManifestAndFiles(dir).privacyLocales, ['en-US']);

    // Preview on a partial draft works without mutating tracked files
    const draftPath = join(dir, 'draft.jsonl');
    const draftRows = goodRows.slice(0, 10).map((r, i) => (i === 0 ? { ...r, tr: '' } : r));
    writeFileSync(draftPath, draftRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
    const previewOut = join(dir, 'preview-es.html');
    execFileSync(process.execPath, [join(dir, 'bin/privacy-i18n.mjs'), 'preview', 'es-419', draftPath, '--out', previewOut], {
      cwd: dir,
      encoding: 'utf8',
    });
    const previewHtml = readFileSync(previewOut, 'utf8');
    assert.ok(previewHtml.includes('<html lang="es-419" dir="ltr">'));
    assert.ok(previewHtml.includes('lang="en"'));
    assert.ok(!previewHtml.includes('<link rel="stylesheet" href="/static/tokens.css">'), 'preview inlines tokens.css');
    assert.ok(previewHtml.includes('--paper:'), 'preview carries inlined design tokens');
    assert.deepEqual(validatePrivacyManifestAndFiles(dir).privacyLocales, ['en-US']);

    // Happy-path import (also exercises sorted slot keys like slot-10 before slot-2)
    const sortedSlotRows = goodRows.map((r) => {
      const keys = Object.keys(r.slots).sort();
      const sortedSlots = {};
      for (const k of keys) sortedSlots[k] = r.slots[k];
      return { ...r, slots: sortedSlots };
    });
    const sortedPath = join(dir, 'es-419-sorted.jsonl');
    writeFileSync(sortedPath, sortedSlotRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
    const imported = importPrivacyLocale(dir, 'es-419', sortedPath);
    assert.equal(imported.total, doc.blocks.length);
    assert.equal(imported.keptEnglish, 1);
    assert.deepEqual(imported.locales, ['en-US', 'es-419']);

    // check-pages.mjs WITHOUT I18N_CATALOG and privacy-i18n.mjs check --strict both exit 0
    const envNoCompiler = { ...process.env };
    delete envNoCompiler.I18N_CATALOG;
    delete envNoCompiler.I18N_COMPILER;
    execFileSync(process.execPath, [join(dir, 'bin/check-pages.mjs')], { cwd: dir, env: envNoCompiler });
    execFileSync(process.execPath, [join(dir, 'bin/privacy-i18n.mjs'), 'check', '--strict'], { cwd: dir });

    // Build dist and inspect outputs across all page classes
    const distDir = join(dir, 'dist/public');
    await buildDist(dir, distDir);

    // Bare English privacy.html gains reciprocal hreflang + lang-picker + dir="ltr"
    const bareEnPrivacy = readFileSync(join(distDir, 'privacy.html'), 'utf8');
    assert.ok(bareEnPrivacy.includes('<html lang="en" dir="ltr">'));
    assert.ok(bareEnPrivacy.includes('<link rel="alternate" hreflang="es" href="https://solpbc.org/es-419/privacy">'));
    assert.ok(bareEnPrivacy.includes('<link rel="alternate" hreflang="x-default" href="https://solpbc.org/privacy">'));
    assert.ok(bareEnPrivacy.includes('class="lang-picker"'));
    assert.ok(!bareEnPrivacy.includes('class="lang-picker-auto"'));

    // Explicit /en/privacy.html canonicalizes to bare /privacy, omits hreflang, includes picker + reset row
    const expEnPrivacy = readFileSync(join(distDir, 'en/privacy.html'), 'utf8');
    assert.ok(expEnPrivacy.includes('<link rel="canonical" href="https://solpbc.org/privacy">'));
    assert.ok(!expEnPrivacy.includes('rel="alternate" hreflang='));
    assert.ok(expEnPrivacy.includes('class="lang-picker-auto"'));
    assert.ok(expEnPrivacy.includes('href="/en/contact"'));

    // Translated /es-419/privacy.html and /_auto/es-419/privacy.html pass strict word-for-word verify
    const expEsPrivacy = readFileSync(join(distDir, 'es-419/privacy.html'), 'utf8');
    const autoEsPrivacy = readFileSync(join(distDir, '_auto/es-419/privacy.html'), 'utf8');
    assert.deepEqual(verifyPrivacyHtml(expEsPrivacy, 'es-419', goodRows, doc, { prefixed: true }), []);
    assert.deepEqual(verifyPrivacyHtml(autoEsPrivacy, 'es-419', goodRows, doc, { prefixed: false }), []);
    assert.ok(expEsPrivacy.includes('href="/es-419/contact"'));
    assert.ok(autoEsPrivacy.includes('href="/contact"'));
    assert.ok(expEsPrivacy.includes('html:lang(ko)'));
    assert.ok(expEsPrivacy.includes('html:lang(my)'));

    // Untranslated /fr/privacy.html stays English with honest canonical and language picker
    const expFrPrivacy = readFileSync(join(distDir, 'fr/privacy.html'), 'utf8');
    assert.ok(expFrPrivacy.includes('<html lang="en" dir="ltr">'));
    assert.ok(expFrPrivacy.includes('<link rel="canonical" href="https://solpbc.org/privacy">'));
    assert.ok(!expFrPrivacy.includes('rel="alternate" hreflang='));
    assert.ok(expFrPrivacy.includes('class="lang-picker"'));

    // _headers has Content-Language: es-419 for es-419 and en for untranslated fr
    const distHeaders = readFileSync(join(distDir, '_headers'), 'utf8');
    assert.ok(distHeaders.includes('/es-419/privacy\n  Content-Language: es-419\n/es-419/privacy.html\n  Content-Language: es-419'));
    assert.ok(distHeaders.includes('/fr/privacy\n  Content-Language: en\n/fr/privacy.html\n  Content-Language: en'));

    // english-notice is suppressed for es-419 on BOTH prefixed and /_auto/, kept for fr
    assert.ok(!readFileSync(join(distDir, 'es-419/index.html'), 'utf8').includes('english-notice'));
    assert.ok(!readFileSync(join(distDir, '_auto/es-419/index.html'), 'utf8').includes('english-notice'));
    assert.ok(readFileSync(join(distDir, 'fr/index.html'), 'utf8').includes('english-notice'));
    assert.ok(readFileSync(join(distDir, '_auto/fr/index.html'), 'utf8').includes('english-notice'));

    // Verify mutation detection (1-word change, moved inline tag, altered anchor, metadata change, bidi, wrong lang, dated row)
    assert.ok(verifyPrivacyHtml(expEsPrivacy.replace('ES: The short version', 'ES: The short changed'), 'es-419', goodRows, doc, { prefixed: true }).length > 0);
    assert.ok(verifyPrivacyHtml(expEsPrivacy.replace('<strong>sol pbc</strong>', 'sol <strong>pbc</strong>'), 'es-419', goodRows, doc, { prefixed: true }).length > 0);
    assert.ok(verifyPrivacyHtml(expEsPrivacy.replace('id="short-version"', 'id="short-ver"').replace('href="#short-version" class="heading-link"', 'href="#short-ver" class="heading-link"'), 'es-419', goodRows, doc, { prefixed: true }).length > 0);
    assert.ok(verifyPrivacyHtml(expEsPrivacy.replace('<title>ES:', '<title>WRONG:'), 'es-419', goodRows, doc, { prefixed: true }).length > 0);
    assert.ok(verifyPrivacyHtml(expEsPrivacy.replace('</html>', '\u2068</html>'), 'es-419', goodRows, doc, { prefixed: true }).length > 0);
    assert.ok(verifyPrivacyHtml(expEsPrivacy.replace('<html lang="es-419"', '<html lang="en"'), 'es-419', goodRows, doc, { prefixed: true }).length > 0);
    assert.ok(verifyPrivacyHtml(expEsPrivacy.replace(doc.datedRows[0], doc.datedRows[0].replace(/\d{4}-\d{2}-\d{2}/, '2000-99-99')), 'es-419', goodRows, doc, { prefixed: true }).length > 0);

    // Verify live-origin checker against mocked HTTP responses (happy path + header fault)
    const baseCsp = /^\s*Content-Security-Policy:\s*(.+)$/m.exec(readFileSync(join(dir, 'public/_headers'), 'utf8'))[1].trim();
    const mockFetch = async (url, { headers }) => {
      if (url.endsWith('/es-419/privacy')) {
        return new Response(expEsPrivacy, {
          status: 200,
          headers: { 'Content-Language': 'es-419', 'Content-Security-Policy': baseCsp },
        });
      }
      if (url.endsWith('/privacy') && headers['Accept-Language'] === 'es-419') {
        return new Response(autoEsPrivacy, {
          status: 200,
          headers: { 'Content-Language': 'es-419', Vary: 'Accept-Language', 'Content-Security-Policy': baseCsp },
        });
      }
      return new Response('not found', { status: 404 });
    };
    assert.deepEqual(await verifyLiveOrigin(dir, 'https://solpbc.org', 'es-419', goodRows, doc, mockFetch), []);

    const badCookieFetch = async (url, opts) => {
      const r = await mockFetch(url, opts);
      const h = new Headers(r.headers);
      h.set('Set-Cookie', 'a=1');
      return new Response(await r.text(), { status: r.status, headers: h });
    };
    const cookieErrors = await verifyLiveOrigin(dir, 'https://solpbc.org', 'es-419', goodRows, doc, badCookieFetch);
    assert.ok(cookieErrors.some((e) => e.includes('Set-Cookie')));

    // After an English edit: non-strict check exits 0, --strict exits 1, status distinguishes stale vs kept_english
    writeFileSync(
      join(dir, 'public/privacy.html'),
      html.replace('last updated: ', 'last updated: TEST ')
    );
    execFileSync(process.execPath, [join(dir, 'bin/privacy-i18n.mjs'), 'check'], { cwd: dir });
    assert.throws(
      () => execFileSync(process.execPath, [join(dir, 'bin/privacy-i18n.mjs'), 'check', '--strict'], { cwd: dir, stdio: 'pipe' })
    );
    const st = getPrivacyStatus(dir);
    assert.equal(st.locales['es-419'].state, 'stale');
    assert.equal(st.locales['es-419'].kept_english, 1);
    assert.equal(st.locales['es-419'].fallback_changed, 1);
    assert.equal(st.locales.fr.state, 'untranslated');

    // Manifest drift, empty JSONL, malformed JSONL, disallowed tags, and broken inline slots
    // (including on stale or orphaned rows) all fail closed in BOTH check and buildDist.
    const committedEsPath = join(dir, 'i18n/privacy/es-419.jsonl');
    const savedEsJsonl = readFileSync(committedEsPath, 'utf8');
    const savedManifest = readFileSync(join(dir, 'i18n/privacy/locales.mjs'), 'utf8');
    const assertFailsClosed = async (pattern) => {
      await assert.rejects(() => buildDist(dir, distDir), pattern);
      assert.throws(
        () => execFileSync(process.execPath, [join(dir, 'bin/privacy-i18n.mjs'), 'check'], { cwd: dir, stdio: 'pipe' })
      );
    };

    // 1. Manifest drift
    writeFileSync(join(dir, 'i18n/privacy/locales.mjs'), 'export const PRIVACY_LOCALES = ["en-US"];\n');
    await assertFailsClosed(/disagrees/);
    writeFileSync(join(dir, 'i18n/privacy/locales.mjs'), savedManifest);

    // 2. Empty JSONL
    writeFileSync(committedEsPath, '\n');
    await assertFailsClosed(/empty translation file/);

    // 3. Malformed JSONL
    writeFileSync(committedEsPath, '{bad json\n');
    await assertFailsClosed(/invalid JSON/);

    // 4. Disallowed tag (<script>) in a committed row (even when mismatched with English)
    const scriptRows = goodRows.map((r, i) =>
      i === 0 ? { ...r, tag: 'p', en: '{ $slot-1 }x{ $slot-2 }', tr: '{ $slot-1 }x{ $slot-2 }', slots: { 'slot-1': '[1]', 'slot-2': '[2]' }, tags: ['<script>', '</script>'] } : r
    );
    writeFileSync(committedEsPath, scriptRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
    await assertFailsClosed(/disallowed tag/);

    // 5. Broken inline slot on an orphaned/stale row
    const brokenSlotRows = [
      ...goodRows,
      {
        n: 999,
        id: 'privacy.orphaned.broken',
        risk: 'legal',
        tag: 'p',
        en: '{ $slot-1 }old{ $slot-2 }',
        tr: '{ $slot-1 }viejo',
        slots: { 'slot-1': '[1]', 'slot-2': '[2]' },
        tags: ['<strong>', '</strong>'],
      },
    ];
    writeFileSync(committedEsPath, brokenSlotRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
    await assertFailsClosed(/unclosed slot/);

    writeFileSync(committedEsPath, savedEsJsonl);
  } finally {
    cleanup();
  }
});

test('buildDist at PRIVACY_LOCALES = ["en-US"] keeps dist/public/privacy.html byte-identical to public/privacy.html', async () => {
  const { dir, cleanup } = makeTempRepo();
  try {
    const distDir = join(dir, 'dist/public');
    await buildDist(dir, distDir);
    const src = readFileSync(join(dir, 'public/privacy.html'), 'utf8');
    const built = readFileSync(join(distDir, 'privacy.html'), 'utf8');
    assert.equal(built, src);

    const frPrivacy = readFileSync(join(distDir, 'fr/privacy.html'), 'utf8');
    assert.ok(frPrivacy.includes('<html lang="en" dir="ltr">'));
    assert.ok(frPrivacy.includes('<link rel="canonical" href="https://solpbc.org/privacy">'));
    assert.ok(!frPrivacy.includes('class="lang-picker"'));
    assert.ok(frPrivacy.includes('href="/fr/contact"'));

    const headers = readFileSync(join(distDir, '_headers'), 'utf8');
    assert.ok(headers.includes('/fr/privacy\n  Content-Language: en\n/fr/privacy.html\n  Content-Language: en'));
  } finally {
    cleanup();
  }
});

test('gen-sitemap.sh omits untranslated /<slug>/privacy and includes translated ones with max lastmod', () => {
  const { dir, cleanup } = makeTempRepo();
  try {
    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir });
    execFileSync('git', ['add', '.'], { cwd: dir });
    execFileSync('git', ['commit', '-q', '-m', 'base'], {
      cwd: dir,
      env: { ...process.env, GIT_AUTHOR_DATE: '2026-12-20T12:00:00Z', GIT_COMMITTER_DATE: '2026-12-20T12:00:00Z' },
    });

    // With zero privacy translations: no /<slug>/privacy in sitemap
    execFileSync(join(dir, 'bin/gen-sitemap.sh'), { cwd: dir });
    const sm0 = readFileSync(join(dir, 'public/sitemap.xml'), 'utf8');
    assert.ok(sm0.includes('<loc>https://solpbc.org/privacy</loc>'));
    assert.ok(!sm0.includes('/es-419/privacy'));
    assert.ok(!sm0.includes('/en/privacy'));

    // Import es-419 with a newer commit date and regenerate sitemap
    const doc = parsePrivacyHtml(readFileSync(join(dir, 'public/privacy.html'), 'utf8'));
    const rows = makeTranslatedRows(doc, 'ES');
    const tmpJsonl = join(dir, 'es.jsonl');
    writeFileSync(tmpJsonl, rows.map((r) => JSON.stringify(r)).join('\n') + '\n');
    importPrivacyLocale(dir, 'es-419', tmpJsonl);
    rmSync(tmpJsonl);
    execFileSync('git', ['add', 'i18n/privacy'], { cwd: dir });
    execFileSync('git', ['commit', '-q', '-m', 'add es-419 privacy'], {
      cwd: dir,
      env: { ...process.env, GIT_AUTHOR_DATE: '2026-12-27T12:00:00Z', GIT_COMMITTER_DATE: '2026-12-27T12:00:00Z' },
    });

    execFileSync(join(dir, 'bin/gen-sitemap.sh'), { cwd: dir });
    const sm1 = readFileSync(join(dir, 'public/sitemap.xml'), 'utf8');
    assert.ok(sm1.includes('<loc>https://solpbc.org/es-419/privacy</loc>\n    <lastmod>2026-12-27</lastmod>'));
    assert.ok(!sm1.includes('/fr/privacy'));
    assert.ok(!sm1.includes('/en/privacy'));
  } finally {
    cleanup();
  }
});
