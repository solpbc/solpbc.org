// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

export const SOURCE_LOCALE = 'en-US';

const ES_419_REGIONS = new Set([
  'AR', 'BO', 'BR', 'BZ', 'CL', 'CO', 'CR', 'CU', 'DO', 'EC', 'GT',
  'HN', 'MX', 'NI', 'PA', 'PE', 'PR', 'PY', 'SV', 'US', 'UY', 'VE',
]);

const SIBLING_LOCALES = {
  es: 'es-419',
  'es-es': 'es-419',
};

const AUTONYMS = {
  'en-US': 'English',
  de: 'Deutsch',
  'es-419': 'español (Latinoamérica)',
  fr: 'français',
  hi: 'हिन्दी',
  it: 'italiano',
  my: 'မြန်မာ',
  te: 'తెలుగు',
  th: 'ไทย',
  'zh-Hans': '中文（简体）',
};

const RTL_SCRIPTS = new Set(['Adlm', 'Arab', 'Hebr', 'Nkoo', 'Syrc', 'Thaa']);
const Q_VALUE_RE = /^(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/;

export function localeSlug(locale) {
  return locale === SOURCE_LOCALE ? 'en' : locale.toLowerCase();
}

export function htmlLang(locale) {
  return locale === SOURCE_LOCALE ? 'en' : locale;
}

export function hreflangFor(locale) {
  if (locale === SOURCE_LOCALE) return 'en';
  if (locale === 'es-419') return 'es';
  return locale;
}

export function dirFor(locale) {
  const parsed = parseLocale(locale);
  if (!parsed) return 'ltr';
  return RTL_SCRIPTS.has(parsed.maximize().script) ? 'rtl' : 'ltr';
}

export function autonymFor(locale) {
  if (Object.hasOwn(AUTONYMS, locale)) return AUTONYMS[locale];
  try {
    const label = new Intl.DisplayNames([locale], { type: 'language' }).of(locale);
    if (label) return label;
  } catch {
    // Fall back to the canonical BCP 47 tag.
  }
  return locale;
}

export function orderedLocales(packaged) {
  const unique = [...new Set(packaged)];
  const rest = unique
    .filter((tag) => tag !== SOURCE_LOCALE)
    .sort((a, b) => localeSlug(a).localeCompare(localeSlug(b), 'en'));
  return unique.includes(SOURCE_LOCALE) ? [SOURCE_LOCALE, ...rest] : rest;
}

export function parseLocalePrefix(pathname, packaged) {
  if (!pathname.startsWith('/') || pathname.length <= 1) return null;
  const slash = pathname.indexOf('/', 1);
  const seg = slash === -1 ? pathname.slice(1) : pathname.slice(1, slash);
  if (!seg) return null;
  const rest = slash === -1 ? '/' : pathname.slice(slash);
  const lower = seg.toLowerCase();

  for (const locale of packaged) {
    const slug = localeSlug(locale);
    if (seg === slug) {
      return { locale, slug, rest, redirect: null, hadTrailingSlash: slash !== -1 };
    }
    if (lower === slug || (locale === SOURCE_LOCALE && lower === 'en-us')) {
      return { locale, slug, rest, redirect: `/${slug}${rest}`, hadTrailingSlash: slash !== -1 };
    }
  }
  return null;
}

function parseLocale(rawTag) {
  const normalized = String(rawTag).trim().replaceAll('_', '-');
  if (!normalized || normalized === '*') return null;
  try {
    return new Intl.Locale(normalized);
  } catch {
    return null;
  }
}

function sameScript(candidate, targetScript) {
  const parsed = parseLocale(candidate);
  return parsed !== null && parsed.maximize().script === targetScript;
}

function matchPackagedLocale(loc, packaged, blockBareZh) {
  const find = (candidate) =>
    packaged.find((item) => item.toLowerCase() === candidate.toLowerCase());
  const lang = loc.language;

  if (lang === 'zh' && !loc.script && !loc.region && blockBareZh) {
    return { matched: undefined, blockBareZh: true };
  }

  const exact = find(loc.baseName);
  if (exact) return { matched: exact, blockBareZh };

  const max = loc.maximize();
  if (lang === 'zh') {
    if (max.script === 'Hans') {
      return { matched: find('zh-Hans') ?? find('zh'), blockBareZh };
    }
    if (max.script === 'Hant') {
      const hant = find('zh-Hant');
      return hant ? { matched: hant, blockBareZh } : { matched: undefined, blockBareZh: true };
    }
    return { matched: undefined, blockBareZh: true };
  }

  if (loc.script && loc.region) {
    const matched = find(`${lang}-${loc.script}-${loc.region}`);
    if (matched) return { matched, blockBareZh };
  }

  if (loc.region) {
    const matched = find(`${lang}-${loc.region}`);
    if (matched && (!loc.script || sameScript(matched, max.script))) {
      return { matched, blockBareZh };
    }
  }

  if (lang === 'es' && max.script === 'Latn' && loc.region && ES_419_REGIONS.has(loc.region)) {
    const matched = find('es-419');
    if (matched) return { matched, blockBareZh };
  }

  if (loc.script) {
    const matched = find(`${lang}-${loc.script}`);
    if (matched) return { matched, blockBareZh };
  }

  if (lang === 'en' && max.script === 'Latn') {
    const matched = find(SOURCE_LOCALE) ?? find('en');
    if (matched) return { matched, blockBareZh };
  }

  const bare = packaged.find((item) => {
    const parsed = parseLocale(item);
    return (
      parsed !== null &&
      parsed.language === lang &&
      !parsed.region &&
      parsed.maximize().script === max.script
    );
  });
  if (bare) return { matched: bare, blockBareZh };

  if (!loc.script || loc.script === 'Latn') {
    const siblingKey = (loc.region ? `${lang}-${loc.region}` : lang).toLowerCase();
    const sibling = SIBLING_LOCALES[siblingKey];
    if (sibling) {
      const matched = find(sibling);
      if (matched) return { matched, blockBareZh };
    }
  }

  return { matched: undefined, blockBareZh };
}

export function resolveLocale(acceptLanguage, packaged) {
  if (!packaged || packaged.length <= 1) return SOURCE_LOCALE;
  if (!acceptLanguage) return SOURCE_LOCALE;

  const entries = String(acceptLanguage)
    .split(',')
    .map((part, index) => {
      const [rawTag, ...params] = part.trim().split(';');
      let q = 1;
      let seenQ = false;
      let valid = true;
      for (const param of params) {
        const trimmed = param.trim().toLowerCase();
        if (trimmed.startsWith('q=')) {
          if (seenQ) {
            valid = false;
            break;
          }
          seenQ = true;
          const rawQ = trimmed.slice(2);
          if (!Q_VALUE_RE.test(rawQ)) {
            valid = false;
            break;
          }
          q = Number(rawQ);
        }
      }
      return { tag: rawTag.trim(), q, valid, index };
    })
    .filter((entry) => entry.valid && entry.tag.length > 0 && entry.tag !== '*' && entry.q > 0)
    .sort((a, b) => b.q - a.q || a.index - b.index);

  let blockBareZh = false;
  for (const { tag } of entries) {
    const loc = parseLocale(tag);
    if (!loc) continue;
    const result = matchPackagedLocale(loc, packaged, blockBareZh);
    blockBareZh = result.blockBareZh;
    if (result.matched) return result.matched;
  }

  return SOURCE_LOCALE;
}
