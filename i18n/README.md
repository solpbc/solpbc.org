# solpbc.org string catalog

When `compiler.json` lists more than one locale, the site serves generated pages using cookie-free `Accept-Language` negotiation on bare URLs and static `/<locale>/` path prefixes (including explicit `/en/`); single-locale builds serve bare English without prefixes or negotiation. `catalog/source/en-US.ftl` supplies English visitor text. Each message has translator context in `catalog/meta/`. `compiler.json` pins the solstone-journal catalog compiler and its registry digest. Nothing under `i18n/` is served directly to visitors.

## editing and regenerating

1. Edit the English message and its sidecar. Keep its id for a prose edit. A changed argument contract or protected-slot contract requires a new id; retire the old id with `retire --id OLD --replacement NEW`. Register new identities with `history`.
2. Run the pinned compiler's `lock i18n/catalog`. Copy each changed message's `source` hash from `source-lock.json` into its sidecar's `source_revision`. The compiler supplies this hash; do not calculate it from FTL text.
3. From the repository root, regenerate the committed ESM and pages together:

```sh
I18N_CATALOG=/path/to/pinned/i18n-catalog node bin/check-pages.mjs --write
make check
```

Build that binary from the revision in `compiler.json`, using `tools/i18n/README.md` in the compiler repository. `--write` requires the compiler. It validates the catalog, replaces `generated/esm/`, records hashes of all catalog inputs, then renders the committed English pages, scripts and `worker.js`. Commit the catalog, generated resources and rendered files together.

Without the compiler, `make check` verifies those input hashes and compares every generated English page, script and `worker.js` to the committed output. With `I18N_CATALOG` set it also recompiles the production ESM bundle and compares the complete ESM file set. Missing messages, missing arguments, stale inputs and changed committed pages fail. `make build` (run by `make deploy`; `wrangler deploy` invokes `node bin/build-dist.mjs` directly via `[build]`) copies `public/` and, when more than one locale is packaged, renders every packaged locale from the committed ESM files into gitignored `dist/public/` using pure Node, so deploying needs no Rust compiler.

## templates and inline elements

A template token names its output context:

- `%%html:MESSAGE%%`: escaped text, with any inline markers removed after validation.
- `%%rich:MESSAGE%%`: escaped text with numbered markers expanded to template-owned inline elements.
- `%%attr:MESSAGE%%`: escaped text inside a double-quoted attribute.
- `%%css:MESSAGE%%`: a complete CSS string, with quotes, controls and style terminators escaped.
- `%%js:MESSAGE%%`: a complete JSON-serialized JavaScript string literal. Do not put quotes around the token.

Append a JSON argument object after the id, for example `%%html:solpbc.site.contact.send {"state":"idle"}%%`. Argument values are passed to the generated typed API.

A linked sentence stays one message, such as `words [1]link text[/1] more words`. `templates/inline.json` maps its numbered pairs to exact opening and closing tags. Only `a`, `span` and `strong` elements are admitted. Tags, URLs and attributes live there; the catalog supplies their translated text. Each pair must occur once, with balanced nesting. Translators may move pairs and words together. The plain `html` form renders the same whole message without decoration where another page needs it.

Text is escaped before template elements are inserted. Attribute tokens escape ampersands, angle brackets and double quotes. Script tokens use JSON serialization and escape less-than signs and JavaScript line separators. Rendering uses `useIsolating: false` for all rendered locales. No browser language selects an unshipped locale.

## scope

Home, contact, thanks, 404, brands, `contact.js`, `brand.js` and `worker.js` are generated (`worker.js` keeps literal English API error codes mapped client-side by `contact.js`). Blog, legal pages, talks, PDFs, governance documents, the sitemap and downloadable brand assets stay outside the build. The hidden contact-field label `company` remains a literal.

## Draft locales

Any future draft locale registered in the pinned locale registry (`tier: "draft"`; `development` released, `production` withheld) keeps its draft translations in `catalog/translations/<locale>.ftl` (or sharded files under `catalog/translations/<locale>/`), and production builds exclude it. The thirteen translated locales (`de`, `es-419`, `fr`, `hi`, `id`, `it`, `ja`, `ko`, `my`, `pt-BR`, `te`, `th` and `zh-Hans`) are released in production alongside `en-US`. Unapproved legal and statutory messages stay absent from translation files for draft and ordinary release locales and fall back to English in development and production builds. When editing English prose, run `i18n-catalog lock i18n/catalog` to refresh `source-lock.json`, copy each changed `source` hash into its sidecar `source_revision`, and do not pass `--acknowledge <locale>` for any locale whose translation you have not updated: leaving prior acknowledgments untouched marks edited entries stale until a translator updates them.
