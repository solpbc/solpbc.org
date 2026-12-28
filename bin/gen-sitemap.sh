#!/bin/sh
# gen-sitemap.sh — regenerate public/sitemap.xml from the public/ tree.
#
# Rebuilds sitemap.xml deterministically from committed English pages plus
# the non-English packaged locales declared in i18n/compiler.json for the
# indexable localized routes (/, /brands/, /contact), and the non-English
# locales declared in i18n/privacy/locales.mjs for /privacy. Explicit /en/
# escape-hatch URLs canonicalize to the bare English URLs and stay out of
# the sitemap.
#
# Rules:
#   - Every non-noindex .html file under public/ becomes one <url>.
#   - <loc> is the page's own <link rel="canonical"> when it declares one,
#     falling back to the clean URL the worker serves.
#   - Pages carrying a robots "noindex" meta are skipped (e.g. /contact/thanks, 404).
#   - For indexable catalog routes, emit one <url> per non-source packaged locale
#     under /<slug><path> using the newer commit date of the HTML page and that
#     locale's generated .ftl file.
#   - Binaries (PDF/zip) are never in the sitemap — only .html is walked.
set -eu

cd "$(dirname "$0")/.."
ROOT=public
BASE=https://solpbc.org
OUT="$ROOT/sitemap.xml"

non_source_locales=$(node --input-type=module -e '
  import { readFileSync } from "node:fs";
  const cfg = JSON.parse(readFileSync("i18n/compiler.json", "utf8"));
  const items = [...new Set(cfg.locales)]
    .filter((tag) => tag !== "en-US")
    .map((tag) => `${tag} ${tag.toLowerCase()}`)
    .sort((a, b) => a.localeCompare(b, "en"));
  for (const line of items) console.log(line);
')

privacy_locales=$(node --input-type=module -e '
  import { PRIVACY_LOCALES } from "./i18n/privacy/locales.mjs";
  const items = [...new Set(PRIVACY_LOCALES)]
    .filter((tag) => tag !== "en-US")
    .map((tag) => `${tag} ${tag.toLowerCase()}`)
    .sort((a, b) => a.localeCompare(b, "en"));
  for (const line of items) console.log(line);
')

git_date() {
  d=$(git log -1 --format=%cs -- "$1" 2>/dev/null || true)
  [ -n "$d" ] || d=$(date +%F)
  printf '%s' "$d"
}

max_date() {
  if [ "$1" \> "$2" ]; then
    printf '%s' "$1"
  else
    printf '%s' "$2"
  fi
}

tmp=$(mktemp)
{
  echo '<?xml version="1.0" encoding="UTF-8"?>'
  echo '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'

  find "$ROOT" -type f -name '*.html' | LC_ALL=C sort | while IFS= read -r f; do
    # Skip pages that opt out of indexing.
    if grep -qi 'name="robots"[^>]*noindex' "$f"; then
      continue
    fi

    # Prefer the page's declared canonical; fall back to the clean URL.
    loc=$(grep -o '<link rel="canonical" href="[^"]*"' "$f" 2>/dev/null \
            | head -1 | sed -e 's/.*href="//' -e 's/"$//')
    if [ -z "$loc" ]; then
      rel=${f#"$ROOT"/}
      case "$rel" in
        index.html)   path='/' ;;                  # site root
        */index.html) path="/${rel%index.html}" ;; # directory -> /dir/
        *.html)       path="/${rel%.html}" ;;      # clean URL, no .html
      esac
      loc="$BASE$path"
    fi

    lastmod=$(git_date "$f")

    printf '  <url>\n    <loc>%s</loc>\n    <lastmod>%s</lastmod>\n  </url>\n' \
      "$loc" "$lastmod"

    if [ -n "$non_source_locales" ]; then
      case "$f" in
        public/index.html|public/brands/index.html|public/contact/index.html)
          route_path=${loc#"$BASE"}
          printf '%s\n' "$non_source_locales" | while IFS=' ' read -r tag slug; do
            [ -n "$tag" ] || continue
            ftl="i18n/generated/esm/solpbc-org/${tag}.ftl"
            loc_mod="$lastmod"
            if [ -f "$ftl" ]; then
              ftl_date=$(git_date "$ftl")
              loc_mod=$(max_date "$lastmod" "$ftl_date")
            fi
            printf '  <url>\n    <loc>%s/%s%s</loc>\n    <lastmod>%s</lastmod>\n  </url>\n' \
              "$BASE" "$slug" "$route_path" "$loc_mod"
          done
          ;;
        public/privacy.html)
          if [ -n "$privacy_locales" ]; then
            route_path=${loc#"$BASE"}
            printf '%s\n' "$privacy_locales" | while IFS=' ' read -r tag slug; do
              [ -n "$tag" ] || continue
              jsonl="i18n/privacy/${tag}.jsonl"
              loc_mod="$lastmod"
              if [ -f "$jsonl" ]; then
                jsonl_date=$(git_date "$jsonl")
                loc_mod=$(max_date "$lastmod" "$jsonl_date")
              fi
              printf '  <url>\n    <loc>%s/%s%s</loc>\n    <lastmod>%s</lastmod>\n  </url>\n' \
                "$BASE" "$slug" "$route_path" "$loc_mod"
            done
          fi
          ;;
      esac
    fi
  done

  echo '</urlset>'
} >"$tmp"

mv "$tmp" "$OUT"
echo "gen-sitemap: wrote $OUT ($(grep -c '<url>' "$OUT") urls)"
