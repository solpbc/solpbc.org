# contributor instructions

solpbc.org is a static site served by a Cloudflare Worker.

## visitor text

English lives in `i18n/catalog/source/en-US.ftl`, with translator context in `i18n/catalog/meta/`. Change text there, never in generated HTML or JavaScript. Keep the message id when its meaning and argument contract stay the same. Follow `i18n/README.md` for history changes and regeneration.

`i18n/templates/` owns page structure, inline elements, links and attributes. A linked sentence is one message: numbered markers let its words move around the link. Add or move markup in the templates, including `inline.json`. Do not split a sentence into word fragments.

Generated files are committed: `public/index.html`, `public/404.html`, `public/contact/index.html`, `public/contact/thanks/index.html`, `public/contact/contact.js`, `public/brands/index.html`, `public/brands/brand.js`, and `worker.js`. Edit their templates. The brands page's inline SVG is in its template.

Run `make check` before committing. It checks catalog freshness, regenerates the English page strings and `worker.js` in memory, compares committed output, and runs escaping, marker, locale-negotiation and Worker routing tests. `make build` copies committed `public/` into gitignored `dist/public/` and, when more than one locale is packaged, renders localized trees from the committed JavaScript catalog (`i18n/generated/esm/`) with no catalog compiler required. `make deploy` refreshes brand downloads and the sitemap, runs `make build` to stage `dist/public/`, and deploys with `wrangler deploy` (which also invokes `node bin/build-dist.mjs` via `[build]`). Committed English files under `public/` are left unchanged by `make build`.

## privacy policy localization

`public/privacy.html` remains the English source of truth outside `i18n/catalog/`, so editing English requires no catalog compiler. Per-locale translations live in `i18n/privacy/<locale>.jsonl` alongside the generated `i18n/privacy/locales.mjs` manifest (`PRIVACY_LOCALES`). `make build` stages `/<locale>/privacy` and bare-negotiated `/_auto/<locale>/privacy` from `public/privacy.html` plus `i18n/privacy/*.jsonl`, falling back per block to current English if an English block changed after translation. Dated rows under *Recent changes*, `/privacy/changelog`, and `/copyright` stay in English. See `i18n/README.md` § privacy policy for the `bin/privacy-i18n.mjs` commands (`extract`, `import`, `preview`, `status`, `check`, `verify`).

## excluded files

The blog publisher owns `public/blog/`. Legal pages (`articles.html`, `bylaws.html`, `copyright.html`, `privacy.html`, and `privacy/changelog.html`) stay hand-maintained outside `i18n/catalog/` (only `privacy.html` is localized via `i18n/privacy/`). Leave talks, PDFs, governance documents, the sitemap and downloadable brand assets outside the catalog build.

The hidden contact field labeled `company` is a deliberate literal. Do not submit the production contact form to test a change; drive responses locally.
