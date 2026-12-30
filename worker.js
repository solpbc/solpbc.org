// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc
//
// solpbc.org — company site Worker
// Serves static assets, negotiates Accept-Language on bare catalog routes,
// serves explicit /<locale>/ pages, handles POST /api/contact, and applies
// per-page security headers.

import {
  SOURCE_LOCALE,
  htmlLang,
  localeSlug,
  parseLocalePrefix,
} from './bin/locale.mjs';
import { negotiateAcceptLanguage } from './i18n/generated/esm/solpbc-org/api.mjs';
import { PRIVACY_LOCALES } from './i18n/privacy/locales.mjs';

const PACKAGED_LOCALES = ["en-US","de","es-419","fr","hi","id","it","ja","ko","mr","my","pt-BR","te","th","vi","zh-Hans"];
const MULTI_LOCALE = PACKAGED_LOCALES.length > 1;
const PACKAGED_SLUGS = new Set(PACKAGED_LOCALES.map(localeSlug));
const PRIVACY_LOCALE_SET = new Set(PRIVACY_LOCALES);

const TURNSTILE_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const HTML_CACHE_CONTROL = 'public, max-age=0, must-revalidate';

// Base security headers applied by applySecurityHeaders() to Worker-served responses.
// INVARIANT: this Content-Security-Policy is the site's base policy and MUST stay
// byte-identical to the /* CSP in public/_headers (which the assets runtime applies to
// every directly-served asset — i.e. every page NOT in wrangler.toml `run_worker_first`).
// Looser per-page policies (CONTACT/DEMO/TALKS/BRANDS_CSP below) belong ONLY to their
// run_worker_first paths; never fold their relaxations into this base or into _headers.
const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
};

const CONTACT_CSP =
  "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; " +
  "script-src 'self' https://challenges.cloudflare.com; " +
  'frame-src https://challenges.cloudflare.com; ' +
  "connect-src 'self' https://challenges.cloudflare.com; " +
  "frame-ancestors 'none'";

// Scoped relaxed CSP for /demo/* — stage-tool walkthroughs that need same-origin
// scripts and inline styles. Not a public surface.
const DEMO_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
  "base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

// Scoped CSP for /brands/ — the brand media portal needs same-origin clipboard
// JS (the base CSP has no script-src, so page JS is otherwise blocked). Base
// CSP + script-src 'self' only: no connect-src (the Clipboard API is not a
// network fetch), no external origins. The page makes zero third-party
// requests by design — that is the brand.
const BRANDS_CSP =
  "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; " +
  "img-src 'self'; script-src 'self'; frame-ancestors 'none'";

// Scoped CSP for /talks/* — recorded talk pages embed Cloudflare Stream.
// Allows stream embed scripts, video frames, and HLS connections. frame-src and
// frame-ancestors include 'self' so a talk page can iframe a same-origin sibling
// and be framed by one; same-origin only — no cross-origin framing.
const TALKS_CSP =
  "default-src 'self'; " +
  "script-src 'self' 'unsafe-inline' https://embed.cloudflarestream.com; " +
  "style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data: https://customer-eyrmf7nulbdv9pd7.cloudflarestream.com; " +
  "font-src 'self'; " +
  "connect-src 'self' https://customer-eyrmf7nulbdv9pd7.cloudflarestream.com; " +
  "media-src 'self' https://customer-eyrmf7nulbdv9pd7.cloudflarestream.com; " +
  "frame-src 'self' https://customer-eyrmf7nulbdv9pd7.cloudflarestream.com https://embed.cloudflarestream.com; " +
  "base-uri 'self'; form-action 'self'; frame-ancestors 'self'";

const SOLSTONE_BRAND_ORIGIN = 'https://solstone.app';
const SOLSTONE_MARK_PATHS = new Set([
  '/brands/mark',
  '/brands/mark/',
  '/brands/mark.html',
  '/brand/mark',
  '/brand/mark/',
  '/brand/mark.html',
]);

const SOLSTONE_BLOG_ORIGIN = 'https://solstone.app';
const SOLSTONE_BLOG_SLUGS = new Set([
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
]);

const CATALOG_HTML_ASSETS = new Map([
  ['/', { asset: '/', csp: '/' }],
  ['/brands/', { asset: '/brands/', csp: '/brands/' }],
  ['/contact', { asset: '/contact/', csp: '/contact' }],
  ['/contact/', { asset: '/contact/', csp: '/contact/' }],
  ['/contact/thanks', { asset: '/contact/thanks/', csp: '/contact/thanks' }],
  ['/contact/thanks/', { asset: '/contact/thanks/', csp: '/contact/thanks/' }],
  ['/404', { asset: '/404', csp: '/404' }],
  ['/404.html', { asset: '/404', csp: '/404' }],
]);

const CATALOG_INDEX_REDIRECTS = new Map([
  ['/index.html', '/'],
  ['/brands/index.html', '/brands/'],
  ['/contact/index.html', '/contact'],
  ['/contact/thanks/index.html', '/contact/thanks'],
  ['/privacy/', '/privacy'],
  ['/privacy.html', '/privacy'],
]);

// --- helpers ---

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function redirect(url, status = 301) {
  return new Response(null, { status, headers: { Location: url } });
}

function methodNotAllowed(allow) {
  return new Response(null, { status: 405, headers: { Allow: allow } });
}

function assetRequest(url, request, headersOverride = null) {
  return new Request(url, {
    method: request.method,
    headers: headersOverride ?? request.headers,
  });
}

function suffixEtag(etag, slug) {
  if (!etag) return etag;
  const match = /^(W\/)?"(.*)"$/.exec(etag.trim());
  if (!match) return etag;
  const [, weak = '', value] = match;
  return `${weak}"${value}-${slug}"`;
}

function unscopeIfNoneMatch(headerValue, slug) {
  if (!headerValue) return null;
  const suffix = `-${slug}`;
  const parts = headerValue
    .split(',')
    .map((part) => part.trim())
    .map((part) => {
      if (part === '*') return '*';
      const match = /^(W\/)?"(.*)"$/.exec(part);
      if (!match || !match[2].endsWith(suffix)) return null;
      return `${match[1] ?? ''}"${match[2].slice(0, -suffix.length)}"`;
    })
    .filter(Boolean);
  return parts.length > 0 ? parts.join(', ') : null;
}

function appendVary(headers, token) {
  const existing = headers.get('Vary');
  if (!existing) {
    headers.set('Vary', token);
    return;
  }
  const items = existing.split(',').map((item) => item.trim()).filter(Boolean);
  if (!items.some((item) => item.toLowerCase() === token.toLowerCase())) {
    items.push(token);
  }
  headers.set('Vary', items.join(', '));
}

function makeResponse(request, body, status, headers) {
  const noBody = request.method === 'HEAD' || status === 204 || status === 304;
  return new Response(noBody ? null : body, { status, headers });
}

function clampText(value, maxLength) {
  return String(value ?? '').trim().slice(0, maxLength);
}

function isValidEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value || '');
}

function applySecurityHeaders(response, pathname) {
  const newResponse = new Response(response.body, response);
  const isContactPage = pathname === '/contact' || pathname.startsWith('/contact/');
  const isDemoPage = pathname.startsWith('/demo/');
  const isTalksPage = pathname === '/talks' || pathname.startsWith('/talks/');
  const isBrandsPage =
    pathname === '/brands' || pathname === '/brands.html' || pathname.startsWith('/brands/');

  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    if (key === 'Content-Security-Policy' && isContactPage) {
      newResponse.headers.set(key, CONTACT_CSP);
    } else if (key === 'Content-Security-Policy' && isDemoPage) {
      newResponse.headers.set(key, DEMO_CSP);
    } else if (key === 'Content-Security-Policy' && isTalksPage) {
      newResponse.headers.set(key, TALKS_CSP);
    } else if (key === 'Content-Security-Policy' && isBrandsPage) {
      newResponse.headers.set(key, BRANDS_CSP);
    } else if (key === 'X-Frame-Options' && isTalksPage) {
      // /talks/* may iframe a same-origin sibling. X-Frame-Options: DENY is absolute
      // and would block that even with TALKS_CSP frame-ancestors 'self'.
      newResponse.headers.set(key, 'SAMEORIGIN');
    } else {
      newResponse.headers.set(key, value);
    }
  }

  return newResponse;
}

async function serveNegotiated(
  request,
  env,
  bareAssetPath,
  cspPathname,
  statusOverride = null,
  allowedLocales = PACKAGED_LOCALES
) {
  const locale = negotiateAcceptLanguage(request.headers.get('Accept-Language'), allowedLocales);
  const slug = localeSlug(locale);
  const targetUrl = new URL(request.url);
  targetUrl.pathname = locale === SOURCE_LOCALE ? bareAssetPath : `/_auto/${slug}${bareAssetPath}`;

  const subHeaders = new Headers(request.headers);
  const incomingInm = subHeaders.get('If-None-Match');
  if (incomingInm) {
    const unscoped = statusOverride === null ? unscopeIfNoneMatch(incomingInm, slug) : null;
    if (unscoped) {
      subHeaders.set('If-None-Match', unscoped);
    } else {
      subHeaders.delete('If-None-Match');
    }
  }
  if (statusOverride !== null) {
    subHeaders.delete('If-Modified-Since');
  }

  const assetResponse = await env.ASSETS.fetch(assetRequest(targetUrl, request, subHeaders));
  const headers = new Headers(assetResponse.headers);
  headers.delete('cf-cache-status');
  headers.delete('age');
  appendVary(headers, 'Accept-Language');
  headers.set('Content-Language', htmlLang(locale));
  headers.set('Cache-Control', HTML_CACHE_CONTROL);
  if (headers.has('ETag')) {
    headers.set('ETag', suffixEtag(headers.get('ETag'), slug));
  }
  const status = statusOverride ?? assetResponse.status;
  if (status === 404) {
    headers.set('Content-Type', 'text/html; charset=utf-8');
  }
  return applySecurityHeaders(makeResponse(request, assetResponse.body, status, headers), cspPathname);
}

async function serveExplicitHtml(request, env, locale, assetPath, cspPathname, statusOverride = null) {
  const targetUrl = new URL(request.url);
  targetUrl.pathname = assetPath;
  const subHeaders = new Headers(request.headers);
  if (statusOverride !== null) {
    subHeaders.delete('If-None-Match');
    subHeaders.delete('If-Modified-Since');
  }
  const assetResponse = await env.ASSETS.fetch(assetRequest(targetUrl, request, subHeaders));
  const headers = new Headers(assetResponse.headers);
  headers.delete('cf-cache-status');
  headers.delete('age');
  headers.delete('vary');
  headers.set('Content-Language', htmlLang(locale));
  headers.set('Cache-Control', HTML_CACHE_CONTROL);
  const status = statusOverride ?? assetResponse.status;
  if (status === 404) {
    headers.set('Content-Type', 'text/html; charset=utf-8');
  }
  return applySecurityHeaders(makeResponse(request, assetResponse.body, status, headers), cspPathname);
}

// --- turnstile ---

async function validateTurnstile(env, token, remoteIp) {
  if (!token) return false;
  if (!env.TURNSTILE_SECRET) return false;

  const response = await fetch(TURNSTILE_VERIFY_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      secret: env.TURNSTILE_SECRET,
      response: token,
      remoteip: remoteIp || undefined,
    }),
  });

  if (!response.ok) return false;
  const payload = await response.json();
  return payload.success === true;
}

// --- contact form handler ---

async function handleContact(request, env, ctx, url) {
  const contentType = request.headers.get('Content-Type') || '';
  const isJson = contentType.includes('application/json');
  const rawLang = url.searchParams.get('lang');
  const localePrefix = MULTI_LOCALE && rawLang && PACKAGED_SLUGS.has(rawLang) ? `/${rawLang}` : '';

  function respond(data, status) {
    if (isJson) return jsonResponse(data, status);
    if (data.ok) return redirect(`${localePrefix}/contact/thanks`, 303);
    return redirect(`${localePrefix}/contact?error=1`, 303);
  }

  // Rate limiting
  if (env.CONTACT_LIMITER) {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    try {
      const { success } = await env.CONTACT_LIMITER.limit({ key: ip });
      if (!success) return respond({ ok: false, error: 'too many requests' }, 429);
    } catch {
      // Rate limiter unavailable — proceed without limiting.
    }
  }

  try {
    let body;
    try {
      if (isJson) {
        body = await request.json();
      } else {
        body = await request.formData();
      }
    } catch {
      return respond({ ok: false, error: 'invalid request body' }, 400);
    }

    if (isJson && (body === null || Array.isArray(body) || typeof body !== 'object')) {
      return respond({ ok: false, error: 'invalid request body' }, 400);
    }

    const field = (key) => (body instanceof FormData ? body.get(key) : body[key]);

    // Honeypot
    const honeypot = field('company');
    if (honeypot && String(honeypot).trim() !== '') {
      return respond({ ok: false, error: 'submission rejected' }, 400);
    }

    // Turnstile
    const turnstileToken = field('cf-turnstile-response');
    const ip = request.headers.get('CF-Connecting-IP') || '';
    const turnstileOk = await validateTurnstile(env, turnstileToken, ip);
    if (!turnstileOk) {
      return respond({ ok: false, error: 'verification failed' }, 400);
    }

    // Validate fields
    const name = clampText(field('name'), 200);
    const email = clampText(field('email'), 320);
    const message = clampText(field('message'), 5000);

    if (!isValidEmail(email)) {
      return respond({ ok: false, error: 'valid email is required' }, 400);
    }
    if (!message) {
      return respond({ ok: false, error: 'message is required' }, 400);
    }

    // Build flat payload matching webhook contract
    const submissionId = crypto.randomUUID();
    const submission = {
      type: 'contact.submitted',
      submission_id: submissionId,
      name,
      email,
      message,
      timestamp: new Date().toISOString(),
    };

    // Cache in KV before firing webhook — survives receiver downtime
    if (env.CONTACT_SUBMISSIONS) {
      await env.CONTACT_SUBMISSIONS.put(submissionId, JSON.stringify(submission), {
        expirationTtl: 86400, // 24 hours
      });
    }

    // Fire webhook, delete from KV on success
    if (env.HUB_WEBHOOK_URL) {
      ctx.waitUntil(
        fetch(env.HUB_WEBHOOK_URL, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Hub-Secret': env.HUB_WEBHOOK_SECRET || '',
          },
          body: JSON.stringify(submission),
        })
          .then((res) => {
            if (res.ok && env.CONTACT_SUBMISSIONS) {
              return env.CONTACT_SUBMISSIONS.delete(submissionId);
            }
          })
          .catch((err) => console.error('webhook failed:', err))
      );
    }

    return respond({ ok: true }, 200);
  } catch (err) {
    console.error('contact submission error:', err);
    return respond({ ok: false, error: 'internal error' }, 500);
  }
}

// --- sweep endpoints for recovery ---

// Sweep-endpoint auth uses a DISTINCT secret from the outbound-push
// HUB_WEBHOOK_SECRET (webhook-ingest and contact-sweep are separate trust paths
// and must not share one credential).
function verifySweepSecret(request, env) {
  const secret = env.CONTACT_SWEEP_SECRET;
  if (!secret) return false;
  return request.headers.get('X-Hub-Secret') === secret;
}

async function handleSweepList(request, env) {
  if (!verifySweepSecret(request, env)) {
    return jsonResponse({ error: 'unauthorized' }, 401);
  }
  if (!env.CONTACT_SUBMISSIONS) {
    return jsonResponse({ submissions: [] });
  }
  const list = await env.CONTACT_SUBMISSIONS.list();
  const submissions = [];
  for (const key of list.keys) {
    const value = await env.CONTACT_SUBMISSIONS.get(key.name);
    if (value) {
      try {
        submissions.push(JSON.parse(value));
      } catch {
        // Skip malformed entries
      }
    }
  }
  return jsonResponse({ submissions });
}

async function handleSweepAck(request, env, submissionId) {
  if (!verifySweepSecret(request, env)) {
    return jsonResponse({ error: 'unauthorized' }, 401);
  }
  if (!env.CONTACT_SUBMISSIONS) {
    return jsonResponse({ error: 'not found' }, 404);
  }
  const existing = await env.CONTACT_SUBMISSIONS.get(submissionId);
  if (!existing) {
    return jsonResponse({ error: 'not found' }, 404);
  }
  await env.CONTACT_SUBMISSIONS.delete(submissionId);
  return jsonResponse({ ok: true });
}

// --- main ---

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // www → apex redirect
    if (url.hostname === 'www.solpbc.org') {
      url.hostname = 'solpbc.org';
      return redirect(url.toString(), 301);
    }

    // Demo-day talk short aliases → canonical /talks/2026-05-05-demo-day
    if (
      url.pathname === '/demo' ||
      url.pathname === '/demo/' ||
      url.pathname === '/demo-day' ||
      url.pathname === '/demo-day/' ||
      url.pathname === '/demo/2026-05-05' ||
      url.pathname === '/demo/2026-05-05/'
    ) {
      return redirect('/talks/2026-05-05-demo-day', 302);
    }

    // solstone's brand moved to solstone.app/brand on 2026-11-14. Every old
    // solstone URL answers with a permanent redirect to its new home, for good:
    // these paths are a public contract (READMEs hotlink them). File names under
    // the new asset path are unchanged, and the query string is kept.
    if (SOLSTONE_MARK_PATHS.has(url.pathname)) {
      return redirect(SOLSTONE_BRAND_ORIGIN + '/brand/logo' + url.search, 301);
    }
    if (url.pathname === '/brands/assets/solstone.zip' || url.pathname.startsWith('/brands/assets/solstone/')) {
      return redirect(SOLSTONE_BRAND_ORIGIN + url.pathname.replace(/^\/brands\//, '/brand/') + url.search, 301);
    }

    // /brands and /brands.html → canonical /brands/
    if (url.pathname === '/brands' || url.pathname === '/brands.html') {
      return redirect('/brands/', 301);
    }

    // POST /api/contact → form handler
    if (url.pathname === '/api/contact') {
      if (request.method !== 'POST') {
        return applySecurityHeaders(methodNotAllowed('POST'), url.pathname);
      }
      const response = await handleContact(request, env, ctx, url);
      return applySecurityHeaders(response, url.pathname);
    }

    // GET /api/contact/pending → list cached submissions for sweep
    if (url.pathname === '/api/contact/pending') {
      if (request.method !== 'GET') {
        return applySecurityHeaders(methodNotAllowed('GET'), url.pathname);
      }
      return handleSweepList(request, env);
    }

    // DELETE /api/contact/pending/:id → acknowledge a submission
    if (url.pathname.startsWith('/api/contact/pending/')) {
      if (request.method !== 'DELETE') {
        return applySecurityHeaders(methodNotAllowed('DELETE'), url.pathname);
      }
      const id = url.pathname.slice('/api/contact/pending/'.length);
      return handleSweepAck(request, env, id);
    }

    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return applySecurityHeaders(methodNotAllowed('GET, HEAD'), url.pathname);
    }

    // solstone product blog posts moved to solstone.app/blog/ on 2026-12-14.
    // Permanent 301 redirects preserve subpaths (e.g. /images/...) and query strings.
    const blogMatch = /^\/blog\/([a-z0-9-]+)(?:\/(.*))?$/.exec(url.pathname);
    if (blogMatch && SOLSTONE_BLOG_SLUGS.has(blogMatch[1])) {
      const slug = blogMatch[1];
      const tail = (blogMatch[2] ?? '').replace(/^\/+/, '');
      const targetPath = !tail || tail === 'index.html' ? `/blog/${slug}/` : `/blog/${slug}/${tail}`;
      return redirect(SOLSTONE_BLOG_ORIGIN + targetPath + url.search, 301);
    }

    if (MULTI_LOCALE) {
      // Keep internal bare-negotiated static assets unreachable by direct URL.
      if (url.pathname === '/_auto' || url.pathname.startsWith('/_auto/')) {
        return serveNegotiated(request, env, '/404', '/404', 404);
      }

      // Explicit /<locale>/... routes and case/alias redirects.
      const prefix = parseLocalePrefix(url.pathname, PACKAGED_LOCALES);
      if (prefix) {
        if (prefix.redirect) {
          return redirect(prefix.redirect + url.search, 301);
        }
        if (prefix.rest === '/' && !prefix.hadTrailingSlash) {
          return redirect(`/${prefix.slug}/${url.search}`, 301);
        }
        if (prefix.rest === '/brands' || prefix.rest === '/brands.html') {
          return redirect(`/${prefix.slug}/brands/${url.search}`, 301);
        }
        const indexRedirect = CATALOG_INDEX_REDIRECTS.get(prefix.rest);
        if (indexRedirect) {
          return redirect(`/${prefix.slug}${indexRedirect}${url.search}`, 307);
        }
        const htmlRoute = CATALOG_HTML_ASSETS.get(prefix.rest);
        if (htmlRoute) {
          return serveExplicitHtml(
            request,
            env,
            prefix.locale,
            `/${prefix.slug}${htmlRoute.asset}`,
            htmlRoute.csp
          );
        }
        if (prefix.rest === '/privacy') {
          const effectiveLocale = PRIVACY_LOCALE_SET.has(prefix.locale) ? prefix.locale : SOURCE_LOCALE;
          return serveExplicitHtml(
            request,
            env,
            effectiveLocale,
            `/${prefix.slug}/privacy`,
            '/privacy'
          );
        }
        if (
          prefix.locale !== SOURCE_LOCALE &&
          (prefix.rest === '/brands/brand.js' || prefix.rest === '/contact/contact.js')
        ) {
          const jsResp = await env.ASSETS.fetch(request);
          const headers = new Headers(jsResp.headers);
          headers.delete('cf-cache-status');
          headers.delete('age');
          return applySecurityHeaders(
            makeResponse(request, jsResp.body, jsResp.status, headers),
            prefix.rest
          );
        }
        return serveExplicitHtml(request, env, prefix.locale, `/${prefix.slug}/404`, '/404', 404);
      }

      // Bare catalog index redirects (preserve clean canonical URLs without locking locale).
      const bareRedirect = CATALOG_INDEX_REDIRECTS.get(url.pathname);
      if (bareRedirect) {
        return redirect(bareRedirect + url.search, 307);
      }

      // Bare catalog routes: negotiate Accept-Language in place (HTTP 200).
      const bareRoute = CATALOG_HTML_ASSETS.get(url.pathname);
      if (bareRoute) {
        return serveNegotiated(request, env, bareRoute.asset, bareRoute.csp);
      }

      // Bare /privacy negotiates Accept-Language against PRIVACY_LOCALES in place (HTTP 200).
      if (url.pathname === '/privacy') {
        return serveNegotiated(request, env, '/privacy', '/privacy', null, PRIVACY_LOCALES);
      }
    }

    // Serve static assets (blog, legal pages, talks, brand downloads, static files, 1-locale builds).
    let response = await env.ASSETS.fetch(request);

    // Clean URLs: try .html extension for paths without dots.
    if (response.status === 404 && !url.pathname.endsWith('/') && !url.pathname.includes('.')) {
      const htmlUrl = new URL(request.url);
      htmlUrl.pathname = url.pathname + '.html';
      const htmlResponse = await env.ASSETS.fetch(assetRequest(htmlUrl, request));
      if (htmlResponse.status !== 404) {
        response = htmlResponse;
      }
    }

    // Custom 404 — serve the branded HTML page with strict security headers.
    if (response.status === 404) {
      if (MULTI_LOCALE) {
        return serveNegotiated(request, env, '/404', '/404', 404);
      }
      const notFoundUrl = new URL(request.url);
      notFoundUrl.pathname = '/404';
      const notFoundResponse = await env.ASSETS.fetch(assetRequest(notFoundUrl, request));
      const headers = new Headers(notFoundResponse.headers);
      headers.set('Content-Type', 'text/html; charset=utf-8');
      return applySecurityHeaders(
        makeResponse(request, notFoundResponse.body, 404, headers),
        '/404'
      );
    }

    return applySecurityHeaders(response, url.pathname);
  },
};
