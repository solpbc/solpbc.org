.PHONY: install build deploy dev dev-pages sitemap brands check pseudo-locale

LOCALE ?= es-419
OUT ?= .dev-pages

install:
	@command -v wrangler >/dev/null || { echo "wrangler required (npm i -g wrangler)"; exit 1; }
	@echo "ok — static worker, no build deps"

sitemap:
	./bin/gen-sitemap.sh

brands:
	./bin/gen-brand-assets.sh

build:
	node bin/build-dist.mjs

deploy: brands sitemap build
	wrangler deploy

dev: build
	wrangler dev

check:
	node bin/check-pages.mjs
	node bin/privacy-i18n.mjs check
	node --test bin/render-pages.test.mjs bin/worker.test.mjs bin/privacy-i18n.test.mjs

pseudo-locale:
	node bin/pseudo-locale.mjs --strict

dev-pages:
	node bin/check-pages.mjs --dev --locale $(LOCALE) --out $(OUT)
