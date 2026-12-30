// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

export const SOURCE_LOCALE = 'en-US';

const AUTONYMS = {
  'en-US': 'English',
  de: 'Deutsch',
  'es-419': 'español (Latinoamérica)',
  fr: 'français',
  hi: 'हिन्दी',
  id: 'Bahasa Indonesia',
  it: 'italiano',
  ja: '日本語',
  ko: '한국어',
  mr: 'मराठी',
  my: 'မြန်မာ',
  'pt-BR': 'português (Brasil)',
  te: 'తెలుగు',
  th: 'ไทย',
  vi: 'Tiếng Việt',
  'zh-Hans': '中文（简体）',
};

const RTL_SCRIPTS = new Set(['Adlm', 'Arab', 'Hebr', 'Nkoo', 'Syrc', 'Thaa']);

export function localeSlug(locale) {
  return locale === SOURCE_LOCALE ? 'en' : locale.toLowerCase();
}

export function htmlLang(locale) {
  return locale === SOURCE_LOCALE ? 'en' : locale;
}

export function hreflangFor(locale) {
  if (locale === SOURCE_LOCALE) return 'en';
  if (locale === 'es-419') return 'es';
  // The one Portuguese edition serves Portuguese searches from any region.
  if (locale === 'pt-BR') return 'pt';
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
