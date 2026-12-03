-- ============================================================================
-- META-MOON S.W — Backward-Compatible & Idempotent Supabase SQL Migration
-- Target Project: https://cxrbbqezytzimgcqqlgx.supabase.co
-- IMPORTANT:
--   1. Review carefully before executing in Supabase Dashboard -> SQL Editor.
--   2. Safe to re-run: uses IF NOT EXISTS and guards all policies/views.
--   3. Preserves public.ai_chats (id, user_id, prompt, response, "mode", created_at)
--      and all existing records, wallets, profiles, and RLS rules.
-- ============================================================================

BEGIN;

-- ----------------------------------------------------------------------------
-- 1. PROFILES (Phone, Birthday Verification, Messenger Public JWK)
-- ----------------------------------------------------------------------------
ALTER TABLE IF EXISTS public.profiles
  ADD COLUMN IF NOT EXISTS birth_month text,
  ADD COLUMN IF NOT EXISTS birth_year text,
  ADD COLUMN IF NOT EXISTS birth_cert_url text,
  ADD COLUMN IF NOT EXISTS is_verified_birthday boolean DEFAULT false,
  ADD COLUMN IF NOT EXISTS country_code text,
  ADD COLUMN IF NOT EXISTS public_jwk jsonb,
  ADD COLUMN IF NOT EXISTS is_online boolean DEFAULT false,
  ADD COLUMN IF NOT EXISTS last_seen timestamptz,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz DEFAULT now();

-- ----------------------------------------------------------------------------
-- 2. POSTS, REACTIONS, PHOTO REACTIONS & SHARES
-- ----------------------------------------------------------------------------
ALTER TABLE IF EXISTS public.posts
  ADD COLUMN IF NOT EXISTS privacy text DEFAULT 'public',
  ADD COLUMN IF NOT EXISTS page_id bigint,
  ADD COLUMN IF NOT EXISTS group_id bigint,
  ADD COLUMN IF NOT EXISTS media_url text,
  ADD COLUMN IF NOT EXISTS media_type text,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz DEFAULT now();

ALTER TABLE IF EXISTS public.reactions
  ADD COLUMN IF NOT EXISTS emoji text DEFAULT '❤️';

ALTER TABLE IF EXISTS public.photo_reactions
  ADD COLUMN IF NOT EXISTS emoji text DEFAULT '❤️';

-- ----------------------------------------------------------------------------
-- 3. GROUPS (groups_tbl + group_members + safe public.groups compatibility view)
-- ----------------------------------------------------------------------------
ALTER TABLE IF EXISTS public.groups_tbl
  ADD COLUMN IF NOT EXISTS category text DEFAULT 'Community',
  ADD COLUMN IF NOT EXISTS avatar_url text,
  ADD COLUMN IF NOT EXISTS cover_url text,
  ADD COLUMN IF NOT EXISTS co_admins jsonb DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS is_birthday_group boolean DEFAULT false,
  ADD COLUMN IF NOT EXISTS birth_month text,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz DEFAULT now();

ALTER TABLE IF EXISTS public.group_members
  ADD COLUMN IF NOT EXISTS invited_by uuid,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz DEFAULT now();

DO $$
BEGIN
  IF to_regclass('public.groups_tbl') IS NOT NULL AND to_regclass('public.groups') IS NULL THEN
    EXECUTE 'CREATE VIEW public.groups AS SELECT * FROM public.groups_tbl';
  END IF;
END $$;

-- ----------------------------------------------------------------------------
-- 4. PAGES (Facebook-level Pages, Followers/Likes & Admin/Moderator Roles)
-- ----------------------------------------------------------------------------
ALTER TABLE IF EXISTS public.pages
  ADD COLUMN IF NOT EXISTS followers_list jsonb DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS likes_count integer DEFAULT 0,
  ADD COLUMN IF NOT EXISTS likes_list jsonb DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS co_admins jsonb DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz DEFAULT now();

CREATE TABLE IF NOT EXISTS public.page_followers (
  id bigserial PRIMARY KEY,
  page_id bigint NOT NULL REFERENCES public.pages(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  liked boolean DEFAULT true,
  followed boolean DEFAULT true,
  created_at timestamptz DEFAULT now(),
  UNIQUE (page_id, user_id)
);

CREATE TABLE IF NOT EXISTS public.page_roles (
  id bigserial PRIMARY KEY,
  page_id bigint NOT NULL REFERENCES public.pages(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role text NOT NULL DEFAULT 'moderator' CHECK (role IN ('admin', 'moderator', 'editor')),
  granted_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz DEFAULT now(),
  UNIQUE (page_id, user_id)
);

-- ----------------------------------------------------------------------------
-- 5. STORIES & REELS
-- ----------------------------------------------------------------------------
ALTER TABLE IF EXISTS public.moon_stories
  ADD COLUMN IF NOT EXISTS privacy text DEFAULT 'public',
  ADD COLUMN IF NOT EXISTS views_count integer DEFAULT 0;

ALTER TABLE IF EXISTS public.moon_reels
  ADD COLUMN IF NOT EXISTS privacy text DEFAULT 'public',
  ADD COLUMN IF NOT EXISTS title text,
  ADD COLUMN IF NOT EXISTS likes_count integer DEFAULT 0,
  ADD COLUMN IF NOT EXISTS comments_count integer DEFAULT 0,
  ADD COLUMN IF NOT EXISTS views_count integer DEFAULT 0;

-- ----------------------------------------------------------------------------
-- 6. NOTIFICATIONS
-- ----------------------------------------------------------------------------
ALTER TABLE IF EXISTS public.notifications
  ADD COLUMN IF NOT EXISTS actor_id uuid,
  ADD COLUMN IF NOT EXISTS actor_name text,
  ADD COLUMN IF NOT EXISTS actor_avatar text,
  ADD COLUMN IF NOT EXISTS target_type text,
  ADD COLUMN IF NOT EXISTS target_id text,
  ADD COLUMN IF NOT EXISTS link text;

-- ----------------------------------------------------------------------------
-- 7. MARKETPLACE & JOBS
-- ----------------------------------------------------------------------------
ALTER TABLE IF EXISTS public.market_products
  ADD COLUMN IF NOT EXISTS description text,
  ADD COLUMN IF NOT EXISTS category text DEFAULT 'General',
  ADD COLUMN IF NOT EXISTS currency_code text DEFAULT 'EJM',
  ADD COLUMN IF NOT EXISTS location text,
  ADD COLUMN IF NOT EXISTS condition text DEFAULT 'New',
  ADD COLUMN IF NOT EXISTS status text DEFAULT 'active',
  ADD COLUMN IF NOT EXISTS updated_at timestamptz DEFAULT now();

CREATE TABLE IF NOT EXISTS public.market_orders (
  id bigserial PRIMARY KEY,
  product_id bigint REFERENCES public.market_products(id) ON DELETE SET NULL,
  buyer_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  seller_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  amount_ej numeric NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'escrow_held',
  shipping_address text,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.jobs (
  id bigserial PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  title text NOT NULL,
  company text,
  location text,
  job_type text DEFAULT 'Full-time',
  category text DEFAULT 'General',
  salary_ej numeric DEFAULT 0,
  currency_code text DEFAULT 'EJM',
  description text,
  requirements text,
  status text DEFAULT 'open',
  applicants_count integer DEFAULT 0,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.job_applications (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL REFERENCES public.jobs(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  cover_letter text,
  portfolio_url text,
  status text DEFAULT 'submitted',
  created_at timestamptz DEFAULT now(),
  UNIQUE (job_id, user_id)
);

-- ----------------------------------------------------------------------------
-- 8. MESSENGER E2EE KEYS & CONVERSATIONS
-- ----------------------------------------------------------------------------
ALTER TABLE IF EXISTS public.conversations
  ADD COLUMN IF NOT EXISTS updated_at timestamptz DEFAULT now();

ALTER TABLE IF EXISTS public.messages
  ADD COLUMN IF NOT EXISTS media_url text,
  ADD COLUMN IF NOT EXISTS is_encrypted boolean DEFAULT false,
  ADD COLUMN IF NOT EXISTS e2ee_meta jsonb;

CREATE TABLE IF NOT EXISTS public.chat_keys (
  user_id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  public_jwk jsonb NOT NULL,
  updated_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.conversation_participants (
  id bigserial PRIMARY KEY,
  conversation_id bigint NOT NULL REFERENCES public.conversations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role text DEFAULT 'member',
  joined_at timestamptz DEFAULT now(),
  UNIQUE (conversation_id, user_id)
);

-- ----------------------------------------------------------------------------
-- 9. META-MOON AI (Preserve public.ai_chats & "mode" column — no duplicate table)
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF to_regclass('public.ai_chats') IS NOT NULL THEN
    ALTER TABLE public.ai_chats ENABLE ROW LEVEL SECURITY;
    IF NOT EXISTS (
      SELECT 1 FROM pg_policies
      WHERE schemaname = 'public' AND tablename = 'ai_chats' AND policyname = 'ai_chats_owner_select'
    ) THEN
      CREATE POLICY ai_chats_owner_select ON public.ai_chats
        FOR SELECT TO authenticated USING (auth.uid() = user_id);
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM pg_policies
      WHERE schemaname = 'public' AND tablename = 'ai_chats' AND policyname = 'ai_chats_owner_insert'
    ) THEN
      CREATE POLICY ai_chats_owner_insert ON public.ai_chats
        FOR INSERT TO authenticated WITH CHECK (auth.uid() = user_id);
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM pg_policies
      WHERE schemaname = 'public' AND tablename = 'ai_chats' AND policyname = 'ai_chats_owner_delete'
    ) THEN
      CREATE POLICY ai_chats_owner_delete ON public.ai_chats
        FOR DELETE TO authenticated USING (auth.uid() = user_id);
    END IF;
  END IF;
END $$;

-- ----------------------------------------------------------------------------
-- 10. ROW LEVEL SECURITY POLICIES FOR NEW & EXTENDED TABLES (Idempotent)
-- ----------------------------------------------------------------------------
ALTER TABLE public.page_followers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.page_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.market_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.job_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.chat_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.conversation_participants ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  -- page_followers
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='page_followers' AND policyname='page_followers_public_read') THEN
    CREATE POLICY page_followers_public_read ON public.page_followers FOR SELECT USING (true);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='page_followers' AND policyname='page_followers_auth_write') THEN
    CREATE POLICY page_followers_auth_write ON public.page_followers FOR ALL TO authenticated
      USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  END IF;

  -- page_roles
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='page_roles' AND policyname='page_roles_public_read') THEN
    CREATE POLICY page_roles_public_read ON public.page_roles FOR SELECT USING (true);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='page_roles' AND policyname='page_roles_owner_manage') THEN
    CREATE POLICY page_roles_owner_manage ON public.page_roles FOR ALL TO authenticated
      USING (
        auth.uid() = user_id OR EXISTS (
          SELECT 1 FROM public.pages p WHERE p.id = page_id AND p.owner_id = auth.uid()
        )
      )
      WITH CHECK (
        EXISTS (SELECT 1 FROM public.pages p WHERE p.id = page_id AND p.owner_id = auth.uid())
      );
  END IF;

  -- jobs
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='jobs' AND policyname='jobs_public_read') THEN
    CREATE POLICY jobs_public_read ON public.jobs FOR SELECT USING (true);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='jobs' AND policyname='jobs_owner_insert') THEN
    CREATE POLICY jobs_owner_insert ON public.jobs FOR INSERT TO authenticated WITH CHECK (auth.uid() = user_id);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='jobs' AND policyname='jobs_owner_update') THEN
    CREATE POLICY jobs_owner_update ON public.jobs FOR UPDATE TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='jobs' AND policyname='jobs_owner_delete') THEN
    CREATE POLICY jobs_owner_delete ON public.jobs FOR DELETE TO authenticated USING (auth.uid() = user_id);
  END IF;

  -- job_applications
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='job_applications' AND policyname='job_apps_applicant_or_poster_read') THEN
    CREATE POLICY job_apps_applicant_or_poster_read ON public.job_applications FOR SELECT TO authenticated
      USING (
        auth.uid() = user_id OR EXISTS (SELECT 1 FROM public.jobs j WHERE j.id = job_id AND j.user_id = auth.uid())
      );
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='job_applications' AND policyname='job_apps_applicant_insert') THEN
    CREATE POLICY job_apps_applicant_insert ON public.job_applications FOR INSERT TO authenticated
      WITH CHECK (auth.uid() = user_id);
  END IF;

  -- market_orders
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='market_orders' AND policyname='market_orders_parties_read') THEN
    CREATE POLICY market_orders_parties_read ON public.market_orders FOR SELECT TO authenticated
      USING (auth.uid() = buyer_id OR auth.uid() = seller_id);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='market_orders' AND policyname='market_orders_buyer_insert') THEN
    CREATE POLICY market_orders_buyer_insert ON public.market_orders FOR INSERT TO authenticated
      WITH CHECK (auth.uid() = buyer_id);
  END IF;

  -- chat_keys
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='chat_keys' AND policyname='chat_keys_auth_read') THEN
    CREATE POLICY chat_keys_auth_read ON public.chat_keys FOR SELECT TO authenticated USING (true);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='chat_keys' AND policyname='chat_keys_owner_write') THEN
    CREATE POLICY chat_keys_owner_write ON public.chat_keys FOR ALL TO authenticated
      USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  END IF;

  -- conversation_participants
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='conversation_participants' AND policyname='conv_participants_auth_read') THEN
    CREATE POLICY conv_participants_auth_read ON public.conversation_participants FOR SELECT TO authenticated
      USING (
        auth.uid() = user_id OR EXISTS (
          SELECT 1 FROM public.conversations c WHERE c.id = conversation_id AND c.created_by = auth.uid()
        )
      );
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='conversation_participants' AND policyname='conv_participants_auth_insert') THEN
    CREATE POLICY conv_participants_auth_insert ON public.conversation_participants FOR INSERT TO authenticated
      WITH CHECK (auth.uid() IS NOT NULL);
  END IF;
END $$;

-- ----------------------------------------------------------------------------
-- 11. OWNER SECURITY HELPER, ENHANCED MESSENGER, MOONIE SPACE, ADS, PAYMENTS & AI SECURITY
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.is_metamoon_owner()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
  SELECT lower(coalesce(auth.jwt() ->> 'email', '')) IN (
    'kchigozie37@gmail.com',
    'chigosbestupdate@gmail.com',
    'jochigos@gmail.com'
  );
$$;

ALTER TABLE IF EXISTS public.conversations
  ADD COLUMN IF NOT EXISTS name text,
  ADD COLUMN IF NOT EXISTS is_group boolean DEFAULT false,
  ADD COLUMN IF NOT EXISTS theme text DEFAULT 'cosmic-purple',
  ADD COLUMN IF NOT EXISTS wallpaper text DEFAULT 'nebula',
  ADD COLUMN IF NOT EXISTS profile_effect text DEFAULT 'aurora',
  ADD COLUMN IF NOT EXISTS e2ee_enabled boolean DEFAULT false,
  ADD COLUMN IF NOT EXISTS e2ee_requested_by uuid,
  ADD COLUMN IF NOT EXISTS e2ee_agreed_by jsonb DEFAULT '[]'::jsonb;

ALTER TABLE IF EXISTS public.messages
  ADD COLUMN IF NOT EXISTS reply_to_id text,
  ADD COLUMN IF NOT EXISTS reply_preview text,
  ADD COLUMN IF NOT EXISTS forwarded_from_id text,
  ADD COLUMN IF NOT EXISTS reactions jsonb DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS super_reaction text,
  ADD COLUMN IF NOT EXISTS file_name text,
  ADD COLUMN IF NOT EXISTS delivered_to jsonb DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS read_by jsonb DEFAULT '[]'::jsonb;

CREATE TABLE IF NOT EXISTS public.user_blocks (
  id bigserial PRIMARY KEY,
  blocker_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  blocked_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  reason text,
  created_at timestamptz DEFAULT now(),
  UNIQUE (blocker_id, blocked_id)
);

CREATE TABLE IF NOT EXISTS public.moonie_spaces (
  id bigserial PRIMARY KEY,
  conversation_id text NOT NULL UNIQUE,
  theme text DEFAULT 'cosmic-purple',
  music_vibe text DEFAULT 'Lunar Lo-Fi',
  active_avatars jsonb DEFAULT '[]'::jsonb,
  shared_activities jsonb DEFAULT '[]'::jsonb,
  updated_by uuid,
  updated_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.advertisers (
  id text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  business_name text NOT NULL,
  contact_email text,
  country text DEFAULT 'NG',
  wallet_balance_ej numeric DEFAULT 0,
  status text DEFAULT 'active',
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.ad_campaigns (
  id text PRIMARY KEY,
  advertiser_id text NOT NULL REFERENCES public.advertisers(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  title text NOT NULL,
  objective text DEFAULT 'awareness',
  placement text DEFAULT 'feed',
  media_url text,
  destination_url text,
  cta_label text DEFAULT 'Learn More',
  budget_ej numeric NOT NULL DEFAULT 10,
  spent_ej numeric NOT NULL DEFAULT 0,
  daily_cap_ej numeric DEFAULT 5,
  impressions integer DEFAULT 0,
  clicks integer DEFAULT 0,
  status text DEFAULT 'pending_review',
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.ad_funding_intents (
  id text PRIMARY KEY,
  advertiser_id text NOT NULL REFERENCES public.advertisers(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  amount_ej numeric NOT NULL,
  provider text NOT NULL,
  status text DEFAULT 'pending',
  reference text,
  created_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.ad_enquiries (
  id text PRIMARY KEY,
  name text,
  email text,
  company text,
  budget_tier text,
  message text,
  status text DEFAULT 'new',
  created_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.payment_transactions (
  id text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  purpose text NOT NULL,
  reference_id text,
  provider text NOT NULL,
  provider_ref text,
  currency text DEFAULT 'USD',
  amount_usd numeric NOT NULL DEFAULT 0,
  amount_ej numeric NOT NULL DEFAULT 0,
  status text DEFAULT 'pending',
  proof_url text,
  metadata jsonb DEFAULT '{}'::jsonb,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.security_incidents (
  id text PRIMARY KEY,
  category text NOT NULL,
  severity text NOT NULL DEFAULT 'medium',
  status text NOT NULL DEFAULT 'suspected',
  confidence integer DEFAULT 50,
  title text NOT NULL,
  summary text,
  evidence jsonb DEFAULT '[]'::jsonb,
  consequences text,
  recommended_action text,
  target_user_id text,
  target_email text,
  auto_mitigation_taken text,
  detected_at timestamptz DEFAULT now(),
  resolved_at timestamptz,
  resolved_by text
);

CREATE TABLE IF NOT EXISTS public.ai_action_requests (
  id text PRIMARY KEY,
  incident_id text REFERENCES public.security_incidents(id) ON DELETE SET NULL,
  action_type text NOT NULL,
  target_id text NOT NULL,
  target_label text,
  severity text DEFAULT 'high',
  reason text NOT NULL,
  evidence jsonb DEFAULT '[]'::jsonb,
  consequences text,
  status text DEFAULT 'pending',
  owner_notes text,
  decided_by text,
  decided_at timestamptz,
  created_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.owner_ai_messages (
  id text PRIMARY KEY,
  sender_role text NOT NULL CHECK (sender_role IN ('owner', 'ai')),
  sender_email text,
  sender_name text,
  message text NOT NULL,
  related_incident_id text,
  related_approval_id text,
  created_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.owner_audit_logs (
  id text PRIMARY KEY,
  actor_email text NOT NULL,
  action text NOT NULL,
  target text,
  details jsonb DEFAULT '{}'::jsonb,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE public.user_blocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.moonie_spaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.advertisers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ad_campaigns ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ad_funding_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ad_enquiries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.payment_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_action_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.owner_ai_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.owner_audit_logs ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='user_blocks' AND policyname='user_blocks_self') THEN
    CREATE POLICY user_blocks_self ON public.user_blocks FOR ALL TO authenticated
      USING (auth.uid() = blocker_id) WITH CHECK (auth.uid() = blocker_id);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='moonie_spaces' AND policyname='moonie_spaces_auth_rw') THEN
    CREATE POLICY moonie_spaces_auth_rw ON public.moonie_spaces FOR ALL TO authenticated
      USING (auth.uid() IS NOT NULL) WITH CHECK (auth.uid() IS NOT NULL);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='advertisers' AND policyname='advertisers_self_or_owner') THEN
    CREATE POLICY advertisers_self_or_owner ON public.advertisers FOR ALL TO authenticated
      USING (auth.uid() = user_id OR public.is_metamoon_owner())
      WITH CHECK (auth.uid() = user_id OR public.is_metamoon_owner());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='ad_campaigns' AND policyname='ad_campaigns_public_active_or_owner') THEN
    CREATE POLICY ad_campaigns_public_active_or_owner ON public.ad_campaigns FOR SELECT
      USING (status = 'active' OR auth.uid() = user_id OR public.is_metamoon_owner());
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='ad_campaigns' AND policyname='ad_campaigns_self_write') THEN
    CREATE POLICY ad_campaigns_self_write ON public.ad_campaigns FOR ALL TO authenticated
      USING (auth.uid() = user_id OR public.is_metamoon_owner())
      WITH CHECK (auth.uid() = user_id OR public.is_metamoon_owner());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='ad_funding_intents' AND policyname='ad_funding_self_or_owner') THEN
    CREATE POLICY ad_funding_self_or_owner ON public.ad_funding_intents FOR ALL TO authenticated
      USING (auth.uid() = user_id OR public.is_metamoon_owner())
      WITH CHECK (auth.uid() = user_id OR public.is_metamoon_owner());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='ad_enquiries' AND policyname='ad_enquiries_insert_all') THEN
    CREATE POLICY ad_enquiries_insert_all ON public.ad_enquiries FOR INSERT WITH CHECK (true);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='ad_enquiries' AND policyname='ad_enquiries_owner_select') THEN
    CREATE POLICY ad_enquiries_owner_select ON public.ad_enquiries FOR SELECT TO authenticated
      USING (public.is_metamoon_owner());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='payment_transactions' AND policyname='payments_self_or_owner') THEN
    CREATE POLICY payments_self_or_owner ON public.payment_transactions FOR ALL TO authenticated
      USING (auth.uid() = user_id OR public.is_metamoon_owner())
      WITH CHECK (auth.uid() = user_id OR public.is_metamoon_owner());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='security_incidents' AND policyname='security_incidents_owner_only') THEN
    CREATE POLICY security_incidents_owner_only ON public.security_incidents FOR ALL TO authenticated
      USING (public.is_metamoon_owner()) WITH CHECK (public.is_metamoon_owner());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='ai_action_requests' AND policyname='ai_actions_owner_only') THEN
    CREATE POLICY ai_actions_owner_only ON public.ai_action_requests FOR ALL TO authenticated
      USING (public.is_metamoon_owner()) WITH CHECK (public.is_metamoon_owner());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='owner_ai_messages' AND policyname='owner_ai_messages_owner_only') THEN
    CREATE POLICY owner_ai_messages_owner_only ON public.owner_ai_messages FOR ALL TO authenticated
      USING (public.is_metamoon_owner()) WITH CHECK (public.is_metamoon_owner());
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='owner_audit_logs' AND policyname='owner_audit_logs_owner_only') THEN
    CREATE POLICY owner_audit_logs_owner_only ON public.owner_audit_logs FOR ALL TO authenticated
      USING (public.is_metamoon_owner()) WITH CHECK (public.is_metamoon_owner());
  END IF;
END $$;

COMMIT;
