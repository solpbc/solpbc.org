#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import { randomBytes } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { SOURCE_LOCALE, htmlLang, localeSlug, orderedLocales } from './locale.mjs';
import { renderPrivacyPage, validatePrivacyManifestAndFiles } from './privacy-i18n.mjs';
import { buildPages, readPackagedLocales } from './render-pages.mjs';

export async function buildDist(root, outDir = join(root, 'dist/public')) {
  const packaged = readPackagedLocales(root);
  const esmDir = join(root, 'i18n/generated/esm/solpbc-org');
  const emitted = readdirSync(esmDir)
    .filter((name) => name.endsWith('.ftl'))
    .map((name) => name.slice(0, -4))
    .sort();
  if (JSON.stringify(emitted) !== JSON.stringify([...packaged].sort())) {
    throw new Error(
      `Emitted locales ${JSON.stringify(emitted)} differ from compiler.json ${JSON.stringify(packaged)}`
    );
  }

  const { render } = await import(pathToFileURL(join(esmDir, 'api.mjs')).href);
  const { englishDoc, privacyLocales, rowsByLocale } = validatePrivacyManifestAndFiles(root, { strict: false });
  const publicDir = join(root, 'public');
  const parentDir = dirname(outDir);
  const token = `${process.pid}-${randomBytes(4).toString('hex')}`;
  const stageDir = join(parentDir, `.${basename(outDir)}-stage-${token}`);
  const prevDir = join(parentDir, `.${basename(outDir)}-prev-${token}`);

  mkdirSync(parentDir, { recursive: true });
  rmSync(stageDir, { recursive: true, force: true });

  let written = 0;
  try {
    cpSync(publicDir, stageDir, { recursive: true });

    if (packaged.length > 1) {
      const writeAsset = (relPath, content) => {
        const dest = join(stageDir, relPath);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, content);
        written += 1;
      };

      const headerLines = [
        '',
        '# Generated per-locale Content-Language headers for directly-served static assets.',
      ];

      // Stage bare English privacy.html (byte-identical to public/privacy.html when 0 translations exist;
      // adds reciprocal hreflang and language picker once 1+ translation is committed).
      const bareEnglishPrivacy = renderPrivacyPage(root, render, SOURCE_LOCALE, {
        englishDoc,
        privacyLocales,
        prefixed: false,
        rowsById: null,
      });
      writeFileSync(join(stageDir, 'privacy.html'), bareEnglishPrivacy.html);

      for (const locale of orderedLocales(packaged)) {
        const slug = localeSlug(locale);
        const lang = htmlLang(locale);
        const hasPrivacyTranslation = locale !== SOURCE_LOCALE && privacyLocales.includes(locale);
        const privacyLang = hasPrivacyTranslation ? lang : htmlLang(SOURCE_LOCALE);
        const privacyRows = rowsByLocale.get(locale) ?? null;

        const prefixed = buildPages(root, render, locale, {
          packagedLocales: packaged,
          privacyLocales,
          prefixed: true,
        });

        for (const [name, content] of prefixed) {
          if (!name.startsWith('public/')) continue;
          const rel = name.slice('public/'.length);
          if (rel.endsWith('.js') && locale === SOURCE_LOCALE) continue;
          writeAsset(join(slug, rel), content);
        }

        const prefixedPrivacy = renderPrivacyPage(root, render, locale, {
          englishDoc,
          privacyLocales,
          prefixed: true,
          rowsById: privacyRows,
        });
        writeAsset(join(slug, 'privacy.html'), prefixedPrivacy.html);

        if (locale !== SOURCE_LOCALE) {
          const bare = buildPages(root, render, locale, {
            packagedLocales: packaged,
            privacyLocales,
            prefixed: false,
          });
          for (const [name, content] of bare) {
            if (!name.startsWith('public/') || !name.endsWith('.html')) continue;
            const rel = name.slice('public/'.length);
            writeAsset(join('_auto', slug, rel), content);
          }

          if (hasPrivacyTranslation) {
            const autoPrivacy = renderPrivacyPage(root, render, locale, {
              englishDoc,
              privacyLocales,
              prefixed: false,
              rowsById: privacyRows,
            });
            writeAsset(join('_auto', slug, 'privacy.html'), autoPrivacy.html);
          }
        }

        headerLines.push(
          `/${slug}/`,
          `  Content-Language: ${lang}`,
          `/${slug}/index.html`,
          `  Content-Language: ${lang}`,
          `/${slug}/privacy`,
          `  Content-Language: ${privacyLang}`,
          `/${slug}/privacy.html`,
          `  Content-Language: ${privacyLang}`,
          `/${slug}/404`,
          `  Content-Language: ${lang}`,
          `/${slug}/404.html`,
          `  Content-Language: ${lang}`,
        );
      }

      const baseHeaders = readFileSync(join(publicDir, '_headers'), 'utf8').trimEnd();
      writeFileSync(join(stageDir, '_headers'), `${baseHeaders}\n${headerLines.join('\n')}\n`);
    }

    let swapped = false;
    for (let attempt = 0; attempt < 5; attempt += 1) {
      try {
        if (existsSync(outDir)) {
          renameSync(outDir, prevDir);
        }
        renameSync(stageDir, outDir);
        swapped = true;
        break;
      } catch (swapErr) {
        if (
          attempt < 4 &&
          (swapErr.code === 'ENOTEMPTY' || swapErr.code === 'EEXIST' || swapErr.code === 'ENOENT')
        ) {
          continue;
        }
        throw swapErr;
      }
    }
    if (!swapped) throw new Error(`Failed to swap ${outDir}`);
  } catch (err) {
    rmSync(stageDir, { recursive: true, force: true });
    if (!existsSync(outDir) && existsSync(prevDir)) {
      try { renameSync(prevDir, outDir); } catch { /* best-effort restore */ }
    }
    throw err;
  } finally {
    rmSync(prevDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }

  return { locales: packaged, written, outDir };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const { locales, written, outDir } = await buildDist(root);
  console.log(`ok build-dist: ${locales.length} locale(s), ${written} localized file(s) -> ${outDir}`);
}
