# META-MOON S.W — External Setup & Launch Checklist

All application code, responsive desktop/tablet/mobile grids, Open Graph social link previews, PWA offline caching, local/Supabase auth bridging, Marketplace escrow flow, Admin Control Center, and WebRTC signaling rooms are built and active.

Because external cloud dashboards and private API credentials live outside the codebase, complete the items below in your **Supabase Dashboard** and **AI Studio Secrets** when ready for live production traffic:

---

## 1. Supabase Authentication Settings
In **Supabase Dashboard → Authentication → URL Configuration**:
1. Set **Site URL** to your live app URL:
   - Preview/Prod: `https://ais-pre-i46bwgbbh6gasflbip4xjt-1024727032067.europe-west2.run.app`
2. Add both callback URLs under **Redirect URLs**:
   - `https://ais-dev-i46bwgbbh6gasflbip4xjt-1024727032067.europe-west2.run.app/auth/callback`
   - `https://ais-pre-i46bwgbbh6gasflbip4xjt-1024727032067.europe-west2.run.app/auth/callback`

In **Supabase Dashboard → Authentication → Providers**:
- **Email**: Ensure **Confirm email** is enabled if you want verification OTPs sent for every new account, and customize the **Confirm signup** and **Reset password** email templates to include `{{ .Token }}` (6-digit OTP) and `{{ .ConfirmationURL }}`.
- **Google / Facebook (optional)**: Enable the provider, paste its Client ID & Secret, and copy the Supabase callback URL back into Google Cloud / Meta Developer console. Then add `google,facebook` to `SUPABASE_OAUTH_PROVIDERS` in AI Studio Secrets.

---

## 2. Server Environment Secrets (AI Studio Secrets Panel)
Never put private keys into client HTML/JS. Add the secrets you want active in the **Secrets** panel (matching `.env.example`):

| Variable | Purpose |
| :--- | :--- |
| `ADMIN_EMAIL` | Admin account email for Admin Control Center (`kchigozie37@gmail.com` by default) |
| `SUPABASE_URL` | Your Supabase project URL (`https://cxrbbqezytzimgcqqlgx.supabase.co`) |
| `SUPABASE_ANON_KEY` | Supabase public anon/publishable key |
| `SUPABASE_SERVICE_ROLE_KEY` | Enables direct server-side admin verification, escrow ledger sync, and public Open Graph reads across RLS-protected Supabase tables |
| `SUPABASE_OAUTH_PROVIDERS` | Comma-separated enabled OAuth providers (e.g. `google,facebook`) |
| `GEMINI_API_KEY` | Enables server-side Gemini AI Creator tools (`GET /api/ai/health`) |
| `RESEND_API_KEY` | Sends real OTP verification emails when using local fallback auth |
| `PAYSTACK_SECRET_KEY` | Verifies live EJemma wallet top-ups on `/api/social/wallet/topup` before crediting balance |

---

## 3. Supabase Edge Functions (`moon-ai-assistant` & `hyper-service`)
1. **META-MOON AI (`moon-ai-assistant`)**:
   - Connected directly to `public.ai_chats` (`id, user_id, prompt, response, "mode", created_at`).
   - Deploy/verify the `moon-ai-assistant` Edge Function on `https://cxrbbqezytzimgcqqlgx.supabase.co` with Gemini 2.5 Flash (`gemini-2.5-flash`) enabled and set `GEMINI_API_KEY` under **Supabase Dashboard → Edge Functions → Secrets**.
2. **Runway Video Generation (`hyper-service`)**:
   - Remains locked/gated until verified and funded. Set `RUNWAY_API_KEY` under **Edge Functions → Secrets** before unlocking live video generation.

---

## 4. Backward-Compatible SQL Migration (`supabase_migration.sql`)
Run `/supabase_migration.sql` manually inside **Supabase Dashboard → SQL Editor** (do not skip review; it is idempotent and non-destructive):
- Preserves all existing records, wallets, and `public.ai_chats` (`"mode"` column & RLS policies).
- Adds optional columns for Groups (`category, avatar_url, cover_url, co_admins, is_birthday_group, birth_month`), Pages (`followers_list, likes_count, likes_list, co_admins`), Profiles (`birth_month, birth_year, birth_cert_url, is_verified_birthday, country_code, public_jwk`), Market (`category, description, currency_code, location, status`), and Notifications (`actor_id, actor_name, actor_avatar, target_type, target_id, link`).
- Creates missing supporting tables (`page_followers, page_roles, market_orders, jobs, job_applications, chat_keys, conversation_participants`) and a safe `public.groups` compatibility view over `public.groups_tbl` if absent.

---

## 5. Open Graph Social Preview Verification
Before sharing publicly on WhatsApp, Facebook, X, or Telegram:
- Test shared links (`/post/:id`, `/u/:id`, `/group/:id`, `/page/:id`, `/market/:id`, `/story/:id`, `/reel/:id`, `/job/:id`) with **Facebook Sharing Debugger** or curl:
  - Ensure your Supabase public tables allow anonymous `SELECT` for public items (or configure `SUPABASE_SERVICE_ROLE_KEY` on Node `server.ts` so crawler previews resolve live records).

