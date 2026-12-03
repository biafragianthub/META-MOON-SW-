META-MOON S.W — COMPLETE CLOUDFLARE PAGES DEPLOYMENT PACKAGE
Target Domain: https://metamoonsw.pages.dev

CONTENTS INCLUDED IN META-MOON-SW-DEPLOYMENT
1. Application Entry
   - index.html — Main integrated META-MOON-SW single-page web application (Reference 1 & Reference 2 MoonieVerse design, deep-link return flow, AI caption selector, unlimited password attempts + Forgot Password recovery, anti-wipe profile guards, Stories ID matching & playback fix, native dialog replacement, PWA install wiring, WebRTC room modal, Reel drafts manager).
   - META-MOON-SW-UPDATED.html — Identical copy of the unified index.html for reference/backup.

2. Cloudflare Pages Functions (Server-Side Dynamic Link Previews)
   - functions/[[path]].js — Dynamic Open Graph / Twitter / Schema.org injector supporting:
     * Root `/` general launch/welcome card (`og-metamoon.jpg`, invitation: "Sign Up & Join the META-MOONIEVERSE Social World")
     * Dedicated 12 section cards (`/feed`, `/reels`, `/stories`, `/profile`, `/marketplace`, `/groups`, `/messenger`, `/jobs`, `/ai`, `/notifications`, `/wallet`, `/live` plus `/ejemma`, `/earnings`, `/exchange`, `/ai-command`, `/advertise`)
     * Dynamic individual content previews via Supabase REST (anon key only): `/u/:id`, `/post/:id`, `/reel/:id`, `/story/:id`, `/market/:id`, `/job/:id`, `/group/:id`, `/page/:id`, `/invite/:code`

3. Backend, SQL Migration & Environment Setup
   - supabase_migration.sql — Idempotent, non-destructive PostgreSQL migration for Supabase SQL Editor (adds `jobs`, `job_applications`, `page_followers`, `page_roles`, `market_orders`, `chat_keys`, `conversation_participants`, safe `public.groups` view over `groups_tbl`, and preserves `public.ai_chats`).
   - SUPABASE_SETUP_NOTE.md — Step-by-step instructions for Supabase Auth URLs, Edge Functions (`moon-ai-assistant`, `hyper-service`), SQL migration, and secrets.
   - .env.example — Server-side environment variable template (keep private keys out of client bundles).

4. PWA & Routing Assets
   - manifest.webmanifest — Web App Manifest (`standalone`, official palette `#ffd34d` / `#080a16`, icons 192x192, 512x512, maskable).
   - sw.js — Service worker (static app shell + MoonieVerse preview image cache; never caches auth/API/Supabase mutations).
   - _redirects — Cloudflare Pages SPA fallback (`/* /index.html 200`).
   - icon.svg, pwa-192x192.png, pwa-512x512.png, apple-touch-icon.png.

5. Preview & UI Artwork
   - og-metamoon.jpg, og-system.jpg, og-feed.jpg, og-reel.jpg, og-story.jpg, og-profile.jpg, og-market.jpg, og-group.jpg, og-messenger.jpg, og-job.jpg, og-ai.jpg, og-notifications.jpg, og-wallet.jpg, og-live.jpg, og-post.jpg
   - og/*.jpg & root alias images (ai.jpg, groups.jpg, jobs.jpg, marketplace.jpg, metamoon.jpg, posts.jpg, reels.jpg, stories.jpg, social.jpg)
   - assets/ (moonie-launch-emblem.jpg, moonie-emblem-icon.jpg, moonie-family.jpg, supasonic-creator.jpg, welcome-left.jpg, welcome-right.jpg, images/global_trade_hero_1795887540937.png, images/trade_smart_earbuds_1795887541425.png)
   - design-references/ (APPROVED-01-MOONIEVERSE-DASHBOARD.png, APPROVED-02-LAUNCH-LOADING-WELCOME-LOGIN.png)

CLOUDFLARE PAGES DEPLOYMENT STEPS
1. IMPORTANT: Deploy the ENTIRE META-MOON-SW-DEPLOYMENT folder (or extract/upload the full META-MOON-SW-DEPLOYMENT.zip) as the Cloudflare Pages output/root directory. NEVER upload a single HTML file saved from a preview DOM — doing so leaves /assets/*.jpg, /pwa-*.png, /og-*.jpg, and /functions/[[path]].js missing, causing Cloudflare Pages SPA routing to return 200 text/html instead of images.
2. Note: Cloudflare Pages Dashboard Direct Upload supports static assets (/index.html, /assets/*, /og-*.jpg, /pwa-*.png, /manifest.webmanifest, /sw.js), though it ignores /functions/. For BOTH static image delivery AND dynamic crawler previews (/functions/[[path]].js), deploy using Git integration (Build command: none, Build output directory: .) or Wrangler CLI:
     npx wrangler pages deploy ./META-MOON-SW-DEPLOYMENT --project-name metamoonsw
3. Set Cloudflare Pages Environment Variables (Settings > Variables and Secrets, both Production & Preview):
     SUPABASE_URL = https://cxrbbqezytzimgcqqlgx.supabase.co
     SUPABASE_ANON_KEY = <your public Supabase anon/publishable key>
   NEVER place a Supabase service_role key in index.html or functions/[[path]].js.
4. Review and run `supabase_migration.sql` manually in Supabase Dashboard → SQL Editor so all extended tables (`jobs`, `job_applications`, `page_followers`, `page_roles`, `market_orders`, `chat_keys`, `conversation_participants`) and columns are active alongside RLS.
5. Verify Supabase Edge Function `moon-ai-assistant` (Gemini 2.5 Flash + `public.ai_chats`) and keep `hyper-service` (Runway) & crypto/withdrawals locked until verified and funded.

