import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import express, { type Request, type Response, type NextFunction } from 'express';
import { GoogleGenAI } from '@google/genai';
import {
  OWNER_EMAILS,
  isOwnerEmail,
  isVerifiedOwnerAccount,
  enforceStrictRoleForUser,
  isProtectedSourceRequestPath,
  createOwnerGuard,
  type BasicAuthAccount,
} from './src/server/owners.ts';
import { attachMessengerRealtimeServer, type RealtimeHub } from './src/server/realtime.ts';
import {
  registerAdsAndPaymentRoutes,
  ensureAdsPaymentArrays,
  type AdvertiserRecord,
  type AdCampaignRecord,
  type AdFundingIntentRecord,
  type AdEnquiryRecord,
  type PaymentTransactionRecord,
} from './src/server/ads_payments.ts';
import {
  registerSecurityAiRoutes,
  ensureSecurityAiArrays,
  type SecurityIncidentRecord,
  type AIActionRequestRecord,
  type OwnerAiMessageRecord,
  type OwnerAuditLogRecord,
} from './src/server/security_ai.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const ADMIN_EMAIL = OWNER_EMAILS[0];
const SUPABASE_URL = String(process.env.SUPABASE_URL || 'https://cxrbbqezytzimgcqqlgx.supabase.co').trim().replace(/\/+$/, '');
const SUPABASE_ANON_KEY = String(
  process.env.SUPABASE_ANON_KEY || process.env.SUPABASE_KEY || 'sb_publishable_2U58XTOThwMtYT681g47oA_AFiFqIXC'
).trim();
const SUPABASE_SERVICE_ROLE_KEY = String(process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
const SUPABASE_OAUTH_PROVIDERS = new Set(
  String(process.env.SUPABASE_OAUTH_PROVIDERS || 'google,facebook')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
);
const DATA_DIR = path.resolve(__dirname, 'data');
const MEDIA_DIR = path.resolve(DATA_DIR, 'media');
const DB_PATH = path.resolve(DATA_DIR, 'db.json');
const SECRET_PATH = path.resolve(DATA_DIR, 'session.key');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(MEDIA_DIR, { recursive: true });

function loadOrCreateSessionSecret(): string {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16) {
    return process.env.SESSION_SECRET;
  }
  if (fs.existsSync(SECRET_PATH)) {
    const existing = fs.readFileSync(SECRET_PATH, 'utf8').trim();
    if (existing.length >= 32) return existing;
  }
  const fresh = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SECRET_PATH, fresh, { mode: 0o600 });
  return fresh;
}

const SESSION_SECRET = loadOrCreateSessionSecret();

// ==================== CRYPTO & SECURITY HELPERS ====================

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, hexHash] = parts;
  if (!salt || !hexHash) return false;
  const expected = Buffer.from(hexHash, 'hex');
  const actual = crypto.scryptSync(password, salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function signToken(payload: Record<string, unknown>): string {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(token: string): Record<string, unknown> | null {
  const parts = String(token || '').split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Record<string, unknown>;
    if (typeof parsed.exp === 'number' && Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function escHtml(val: unknown): string {
  return String(val ?? '').replace(/[&<>"']/g, (ch) => {
    if (ch === '&') return '&amp;';
    if (ch === '<') return '&lt;';
    if (ch === '>') return '&gt;';
    if (ch === '"') return '&quot;';
    return '&#39;';
  });
}

// ==================== PERSISTENT DATABASE TYPES & STORE ====================

interface UserAccount extends BasicAuthAccount {
  id: string;
  email: string;
  phone: string;
  passwordHash: string;
  fullName: string;
  role: 'admin' | 'member';
  accountStatus?: 'active' | 'suspended' | 'banned';
  suspendUntil?: string;
  createdAt: string;
}

interface InviteRecord {
  id: string;
  code: string;
  label: string;
  maxUses: number;
  uses: number;
  revoked: boolean;
  createdBy: string;
  createdAt: string;
}

interface OtpPending {
  target: string;
  channel: 'email' | 'phone';
  otp: string;
  fullName: string;
  passwordHash: string;
  inviteCode: string;
  birthMonth: number;
  birthDay: number;
  birthYear: number;
  birthCertificateUrl: string;
  expiresAt: number;
}

interface ProfileRecord {
  id: string;
  first_name: string;
  last_name: string;
  username: string;
  email?: string;
  phone?: string;
  avatar_url: string;
  cover_url: string;
  bio: string;
  category: string;
  lives_in: string;
  country: string;
  state: string;
  hometown: string;
  relationship: string;
  family?: string;
  pronouns?: string;
  languages?: string;
  links?: string;
  work?: string;
  education?: string;
  hobbies?: string;
  travel?: string;
  contact_info?: string;
  ej_balance: number;
  invite_link: string;
  birth_month?: number;
  birth_day?: number;
  birth_year?: number;
  birth_certificate_url?: string;
  birthday_verified?: boolean;
  birthday_verification_status?: 'pending' | 'approved' | 'rejected';
  birthday_cert_submitted_at?: string;
  professional_mode?: boolean;
  active_page_id?: string;
  created_at: string;
}

interface PostPhoto {
  photo_url: string;
  position: number;
}

interface CommentRecord {
  id: number | string;
  post_id: number | string;
  user_id: string;
  user_name: string;
  author_avatar: string;
  text: string;
  parent_id: number | string | null;
  photo_index: number | null;
  reactions: Record<string, string>;
  created_at: string;
}

interface PostRecord {
  id: number | string;
  user_id: string;
  user_name: string;
  author_avatar: string;
  caption: string;
  bg_style: string;
  privacy: string;
  group_id?: string;
  group_name?: string;
  page_id?: string;
  page_name?: string;
  post_photos: PostPhoto[];
  reactions_map: Record<string, string>;
  reactions_list: Array<{ user_id: string; user_name: string; reaction: string }>;
  comments: CommentRecord[];
  photo_comments: CommentRecord[];
  photo_reactions: Array<{ user_id: string; user_name: string; reaction: string; photo_index: number }>;
  views_count: number;
  shares_count: number;
  created_at: string;
}

interface StoryRecord {
  id: string;
  user_id: string;
  user_name: string;
  author_avatar: string;
  media_url: string;
  media_type: 'photo' | 'video';
  caption: string;
  effect: string;
  archived: boolean;
  expires_at: string;
  created_at: string;
}

interface ReelComment {
  id: string;
  user_id: string;
  user_name: string;
  author_avatar: string;
  text: string;
  created_at: string;
}

interface ReelRecord {
  id: string;
  user_id: string;
  user_name: string;
  author_avatar: string;
  page_id?: string;
  page_name?: string;
  media_url: string;
  media_type: 'photo' | 'video';
  caption: string;
  effect: string;
  likes: string[];
  comments: ReelComment[];
  views_count: number;
  created_at: string;
}

interface FriendRequestRecord {
  id: string;
  from_id: string;
  to_id: string;
  status: 'pending' | 'accepted' | 'declined';
  created_at: string;
}

interface NotificationRecord {
  id: string;
  to_user_id: string;
  actor_id: string;
  actor_name: string;
  actor_avatar: string;
  type: string;
  title: string;
  content: string;
  reaction?: string;
  post_id?: number | string;
  comment_id?: number | string;
  group_id?: string;
  page_id?: string;
  request_id?: string;
  conversation_id?: string;
  is_read: boolean;
  created_at: string;
}

interface GroupRecord {
  id: string;
  name: string;
  category: string;
  privacy: 'Public' | 'Private';
  description: string;
  rules?: string;
  cover_url: string;
  avatar_url?: string;
  creator_id: string;
  co_admins?: string[];
  moderators?: string[];
  member_ids: string[];
  pending_ids: string[];
  birth_month?: number;
  is_birthday_group?: boolean;
  verified_member_ids?: string[];
  created_at: string;
}

interface PageRecord {
  id: string;
  name: string;
  username?: string;
  category: string;
  bio: string;
  description: string;
  city?: string;
  website: string;
  contact: string;
  avatar_url: string;
  cover_url: string;
  owner_id: string;
  roles?: Record<string, string>;
  likes: string[];
  followers: string[];
  verified: boolean;
  created_at: string;
}

interface MusicTrackRecord {
  id: string;
  owner_id: string;
  title: string;
  artist: string;
  media_url: string;
  mime_type: string;
  plays: string;
  tab: 'foryou' | 'trending';
  created_at: string;
}

interface MarketProduct {
  id: string;
  title: string;
  category: string;
  description: string;
  ejemma_price: number;
  discount_pct: number;
  flash_deal: boolean;
  stock: number;
  ship_regions: string;
  image_url: string;
  seller_id: string;
  seller_name: string;
  seller_avatar: string;
  created_at: string;
}

interface MarketOrder {
  id: string;
  buyer_id: string;
  seller_ids?: string[];
  items: Array<{ product_id: string; title: string; qty: number; unit_price: number; seller_id?: string }>;
  total_ejemma: number;
  shipping_address: string;
  payout_preference: string;
  escrow_status: string;
  tracking_note?: string;
  dispute_reason?: string;
  updated_at?: string;
  created_at: string;
}

interface JobListing {
  id: string;
  company: string;
  title: string;
  region: 'africa' | 'global';
  location: string;
  remote: boolean;
  ejemma_salary: number;
  salary_period: string;
  description: string;
  poster_id: string;
  poster_name: string;
  status?: 'active' | 'removed';
  applicants: Array<{ user_id: string; note: string; link: string; created_at: string }>;
  reports: Array<{ user_id: string; reason: string; created_at: string }>;
  created_at: string;
}

interface PayoutMethodRecord {
  id: string;
  user_id: string;
  method_type: string;
  bank_name: string;
  account_name: string;
  account_number: string;
  paypal_email?: string;
  usdt_wallet?: string;
  country: string;
  currency_code: string;
  bank_code?: string;
  swift_code?: string;
  payout_provider?: string;
  created_at: string;
}

interface WalletTxnRecord {
  id: string;
  user_id: string;
  title: string;
  amount_ejemma: number;
  payout_currency: string;
  status: string;
  created_at: string;
}

interface ExchangeQuoteRecord {
  id: string;
  user_id: string;
  gross_ejemma: number;
  exchange_fee_ejemma: number;
  withdrawal_fee_ejemma: number;
  net_ejemma: number;
  currency_code: string;
  usd_to_currency_rate: number;
  local_payout_amount: number;
  rate_as_of: string;
  expires_at: string;
  confirmed?: boolean;
  payout_method_id?: string;
  destination_country?: string;
  status?: string;
  requested_at?: string;
}

interface ChatMessageRecord {
  id: string;
  conversation_id: string;
  sender_id: string;
  sender_name: string;
  text: string;
  e2ee?: boolean;
  ciphertext?: string;
  iv?: string;
  sender_pub?: Record<string, unknown>;
  alg?: string;
  reply_to_id?: string | null;
  reply_preview?: string;
  forwarded_from_id?: string | null;
  reactions?: Record<string, string>;
  super_reaction?: string;
  media_url?: string;
  media_type?: string;
  file_name?: string;
  delivered_to?: string[];
  read_by?: string[];
  created_at: string;
}

interface ConversationRecord {
  id: string;
  name?: string;
  is_group?: boolean;
  created_by?: string;
  participants: string[];
  theme?: string;
  wallpaper?: string;
  profile_effect?: string;
  e2ee_enabled?: boolean;
  e2ee_requested_by?: string | null;
  e2ee_agreed_by?: string[];
  space_id?: string;
  updated_at: string;
  last_message: string;
}

interface MoonieSpaceRecord {
  id: string;
  conversation_id: string;
  room_theme: string;
  music_vibe: string;
  status_banner: string;
  avatars: Record<string, { mood: string; aura: string; updated_at: string }>;
  activities: Array<{ id: string; user_id: string; user_name: string; kind: 'sticker' | 'poll' | 'vibe'; label: string; created_at: string }>;
  updated_at: string;
}

interface AiChatRow {
  id: string;
  user_id: string;
  role: 'user' | 'assistant';
  mode: string;
  content: string;
  created_at: string;
}

interface DatabaseSchema {
  users: UserAccount[];
  invites: InviteRecord[];
  profiles: Record<string, ProfileRecord>;
  posts: PostRecord[];
  stories: StoryRecord[];
  reels: ReelRecord[];
  friendships: Array<[string, string]>;
  friendRequests: FriendRequestRecord[];
  dismissedSuggestions: Record<string, string[]>;
  userBlocks: Record<string, string[]>;
  notifications: NotificationRecord[];
  groups: GroupRecord[];
  pages: PageRecord[];
  musicTracks: MusicTrackRecord[];
  marketProducts: MarketProduct[];
  marketOrders: MarketOrder[];
  jobs: JobListing[];
  payoutMethods: PayoutMethodRecord[];
  withdrawals: Array<{ id: string; user_id: string; amount_ejemma: number; payout_currency: string; status: string; created_at: string }>;
  walletTransactions: WalletTxnRecord[];
  exchangeQuotes: ExchangeQuoteRecord[];
  conversations: ConversationRecord[];
  chatMessages: ChatMessageRecord[];
  moonieSpaces: Record<string, MoonieSpaceRecord>;
  chatKeys: Record<string, string>;
  aiHistory: AiChatRow[];
  birthdayWishes: Array<{ id: string; to_user_id: string; from_user_id: string; from_name: string; text: string; created_at: string }>;
  advertisers: AdvertiserRecord[];
  adCampaigns: AdCampaignRecord[];
  adFundingIntents: AdFundingIntentRecord[];
  adEnquiries: AdEnquiryRecord[];
  paymentTransactions: PaymentTransactionRecord[];
  securityIncidents: SecurityIncidentRecord[];
  aiActionRequests: AIActionRequestRecord[];
  ownerAiMessages: OwnerAiMessageRecord[];
  ownerAuditLogs: OwnerAuditLogRecord[];
  nextPostId: number;
  nextCommentId: number;
}

function buildSeedDatabase(): DatabaseSchema {
  const now = Date.now();
  const iso = (offsetMs: number) => new Date(now + offsetMs).toISOString();
  const adminId = 'user_chigozie';
  const amaraId = 'user_amara';
  const kofiId = 'user_kofi';

  const demoPass = hashPassword('MoonStar2026!');

  const profiles: Record<string, ProfileRecord> = {
    [adminId]: {
      id: adminId,
      first_name: 'Chigozirim',
      last_name: 'Jonathan',
      username: 'chigozirim',
      email: ADMIN_EMAIL,
      avatar_url: '/pwa-192x192.png',
      cover_url: '/assets/images/global_trade_hero_1795887540937.png',
      bio: 'Founder of META-MOON S.W • Creator Social, Encrypted Chat & EJemma Economy',
      category: 'Digital creator',
      lives_in: 'Omambala, United States of Biafra',
      country: 'United States of Biafra',
      state: 'Omambala',
      hometown: 'Ogidi',
      relationship: 'Single',
      work: 'META-MOON S.W',
      education: 'Software Systems & Creator Infrastructure',
      ej_balance: 250,
      invite_link: '/invite/MOON-STAR-2026',
      birth_month: new Date().getMonth() + 1,
      birth_day: new Date().getDate(),
      birth_year: 1996,
      birthday_verified: true,
      professional_mode: true,
      created_at: iso(-86400000 * 30),
    },
    [amaraId]: {
      id: amaraId,
      first_name: 'Amara',
      last_name: 'Okafor',
      username: 'amaraokafor',
      email: 'amara@metamoon.sw',
      avatar_url: '/pwa-192x192.png',
      cover_url: '/og-metamoon.jpg',
      bio: 'Visual Storyteller & Global Trade Seller • Aba & Lagos Creator',
      category: 'Artist',
      lives_in: 'Aba, United States of Biafra',
      country: 'United States of Biafra',
      state: 'Aba',
      hometown: 'Aba',
      relationship: 'Single',
      ej_balance: 145,
      invite_link: '/invite/MOON-STAR-2026',
      birth_month: ((new Date().getMonth() + 1) % 12) + 1,
      birth_day: 18,
      birth_year: 1998,
      birthday_verified: true,
      professional_mode: true,
      created_at: iso(-86400000 * 21),
    },
    [kofiId]: {
      id: kofiId,
      first_name: 'Kofi',
      last_name: 'Mensah',
      username: 'kofimensah',
      email: 'kofi@metamoon.sw',
      avatar_url: '/apple-touch-icon.png',
      cover_url: '/og-metamoon.jpg',
      bio: 'Afrobeats Sound Engineer & Tech Gear Reviewer • Accra, Ghana',
      category: 'Musician / Band',
      lives_in: 'Greater Accra, Ghana',
      country: 'Ghana',
      state: 'Greater Accra',
      hometown: 'Accra',
      relationship: 'In a relationship',
      ej_balance: 98.5,
      invite_link: '/invite/MOON-STAR-2026',
      birth_month: 8,
      birth_day: 9,
      birth_year: 1995,
      birthday_verified: true,
      professional_mode: true,
      created_at: iso(-86400000 * 14),
    },
  };

  const monthNames = [
    'January', 'February', 'March', 'April', 'May', 'June',
    'July', 'August', 'September', 'October', 'November', 'December',
  ];

  const birthdayGroups: GroupRecord[] = monthNames.map((mName, idx) => ({
    id: `bday-month-${idx + 1}`,
    name: `${mName} Birthday Stars 🎂`,
    category: 'Birthday Celebration',
    privacy: 'Private',
    description: `Verified ${mName} celebrants on META-MOON S.W. Verified with birth certificate for authentic Supersonic Birthday celebrations.`,
    cover_url: '/og-group.jpg',
    creator_id: adminId,
    member_ids: idx + 1 === profiles[adminId].birth_month ? [adminId] : [],
    pending_ids: [],
    birth_month: idx + 1,
    is_birthday_group: true,
    verified_member_ids: idx + 1 === profiles[adminId].birth_month ? [adminId] : [],
    created_at: iso(-86400000 * 60),
  }));

  const groups: GroupRecord[] = [
    {
      id: 'grp-creators',
      name: 'META-MOON Creators & Reels Lab',
      category: 'Creators & Media',
      privacy: 'Public',
      description: 'Share Reels lighting setups, Green Screen AI transitions, and EJemma monetization growth tactics.',
      cover_url: '/assets/images/global_trade_hero_1795887540937.png',
      creator_id: adminId,
      member_ids: [adminId, amaraId, kofiId],
      pending_ids: [],
      created_at: iso(-86400000 * 20),
    },
    {
      id: 'grp-trade',
      name: 'Global Trade & Verified Suppliers',
      category: 'Commerce & Trade',
      privacy: 'Public',
      description: 'Connect verified merchants across Africa & Worldwide with EJemma Escrow protection and instant NGN/USD rates.',
      cover_url: '/og-group.jpg',
      creator_id: amaraId,
      member_ids: [amaraId, adminId, kofiId],
      pending_ids: [],
      created_at: iso(-86400000 * 15),
    },
    ...birthdayGroups,
  ];

  const pages: PageRecord[] = [
    {
      id: 'page-metamoon',
      name: 'META-MOON S.W Official',
      category: 'Digital Creator',
      bio: 'Official updates, creator monetization releases, and Exchange Bank FX guides.',
      description: 'Official creator network hub for Stories, Reels, Green Screen studio, Encrypted Chat, and EJemma.',
      website: 'https://metamoon.sw',
      contact: ADMIN_EMAIL,
      avatar_url: '/pwa-192x192.png',
      cover_url: '/assets/images/global_trade_hero_1795887540937.png',
      owner_id: adminId,
      likes: [adminId, amaraId, kofiId],
      followers: [adminId, amaraId, kofiId],
      verified: true,
      created_at: iso(-86400000 * 28),
    },
    {
      id: 'page-afrobeats',
      name: 'Afrobeats & Studio Vibes',
      category: 'Music & Culture',
      bio: 'Royalty-free soundtracks, live mixing sessions, and creator collabs.',
      description: 'Curated Afrobeats stems and creator soundtracks ready for Stories and Reels.',
      website: 'https://metamoon.sw/music',
      contact: 'kofi@metamoon.sw',
      avatar_url: '/apple-touch-icon.png',
      cover_url: '/og-metamoon.jpg',
      owner_id: kofiId,
      likes: [kofiId, amaraId],
      followers: [kofiId, amaraId, adminId],
      verified: true,
      created_at: iso(-86400000 * 12),
    },
  ];

  const posts: PostRecord[] = [
    {
      id: 1,
      user_id: adminId,
      user_name: 'Chigozirim Jonathan',
      author_avatar: '/pwa-192x192.png',
      caption:
        'Welcome to META-MOON S.W — share any post, Reel, profile, or Global Trade listing on WhatsApp & Facebook with live dynamic social preview cards before clicking! 🌙✨',
      bg_style: '',
      privacy: 'Public',
      post_photos: [{ photo_url: '/assets/images/global_trade_hero_1795887540937.png', position: 0 }],
      reactions_map: { [amaraId]: 'moon_star', [kofiId]: 'moon_fire' },
      reactions_list: [
        { user_id: amaraId, user_name: 'Amara Okafor', reaction: 'moon_star' },
        { user_id: kofiId, user_name: 'Kofi Mensah', reaction: 'moon_fire' },
      ],
      comments: [
        {
          id: 101,
          post_id: 1,
          user_id: amaraId,
          user_name: 'Amara Okafor',
          author_avatar: '/pwa-192x192.png',
          text: 'The live WhatsApp preview cards look super crisp when sharing creator posts!',
          parent_id: null,
          photo_index: null,
          reactions: { [adminId]: 'moon_love' },
          created_at: iso(-3600000 * 3),
        },
      ],
      photo_comments: [],
      photo_reactions: [],
      views_count: 142,
      shares_count: 18,
      created_at: iso(-3600000 * 5),
    },
    {
      id: 2,
      user_id: amaraId,
      user_name: 'Amara Okafor',
      author_avatar: '/pwa-192x192.png',
      caption:
        'New drop on Global Trade Marketplace: Studio ANC MoonPods & Creator Lighting Kits — all escrow protected in EJEMMA with live USD/NGN settlement! 🎧🔥',
      bg_style: '',
      privacy: 'Public',
      post_photos: [{ photo_url: '/assets/images/trade_smart_earbuds_1795887541425.png', position: 0 }],
      reactions_map: { [adminId]: 'moon_love' },
      reactions_list: [{ user_id: adminId, user_name: 'Chigozirim Jonathan', reaction: 'moon_love' }],
      comments: [],
      photo_comments: [],
      photo_reactions: [],
      views_count: 89,
      shares_count: 9,
      created_at: iso(-3600000 * 9),
    },
    {
      id: 3,
      user_id: kofiId,
      user_name: 'Kofi Mensah',
      author_avatar: '/apple-touch-icon.png',
      caption:
        'Midnight session in Accra! Swipe left on the Story camera effects rail to test Golden Hour & Glass Skin with live AI voiceovers. 🎙️🌙',
      bg_style: 'linear-gradient(135deg,#2a6bff,#7b2aff)',
      privacy: 'Public',
      post_photos: [],
      reactions_map: { [adminId]: 'moon_star', [amaraId]: 'moon_wow' },
      reactions_list: [
        { user_id: adminId, user_name: 'Chigozirim Jonathan', reaction: 'moon_star' },
        { user_id: amaraId, user_name: 'Amara Okafor', reaction: 'moon_wow' },
      ],
      comments: [],
      photo_comments: [],
      photo_reactions: [],
      views_count: 64,
      shares_count: 4,
      created_at: iso(-3600000 * 14),
    },
  ];

  const stories: StoryRecord[] = [
    {
      id: 'story-seed-1',
      user_id: adminId,
      user_name: 'Chigozirim Jonathan',
      author_avatar: '/pwa-192x192.png',
      media_url: '/assets/images/global_trade_hero_1795887540937.png',
      media_type: 'photo',
      caption: 'META-MOON S.W Creator Studio Live ✨',
      effect: 'Golden Hour',
      archived: false,
      expires_at: iso(86400000 * 7),
      created_at: iso(-3600000 * 2),
    },
    {
      id: 'story-seed-2',
      user_id: amaraId,
      user_name: 'Amara Okafor',
      author_avatar: '/pwa-192x192.png',
      media_url: '/assets/images/trade_smart_earbuds_1795887541425.png',
      media_type: 'photo',
      caption: 'Flash Deal in Global Trade 🎧',
      effect: '8K ULTRA HD',
      archived: false,
      expires_at: iso(86400000 * 7),
      created_at: iso(-3600000 * 4),
    },
  ];

  const reels: ReelRecord[] = [
    {
      id: 'reel-seed-1',
      user_id: adminId,
      user_name: 'Chigozirim Jonathan',
      author_avatar: '/pwa-192x192.png',
      media_url: '/assets/images/global_trade_hero_1795887540937.png',
      media_type: 'photo',
      caption: 'Inside META-MOON S.W: Stories, Green Screen Reels & EJemma Wallet 🌙',
      effect: 'Cinematic',
      likes: [amaraId, kofiId],
      comments: [
        {
          id: 'rc-1',
          user_id: kofiId,
          user_name: 'Kofi Mensah',
          author_avatar: '/apple-touch-icon.png',
          text: 'Clean transitions and instant music sync!',
          created_at: iso(-3600000),
        },
      ],
      views_count: 320,
      created_at: iso(-3600000 * 6),
    },
    {
      id: 'reel-seed-2',
      user_id: amaraId,
      user_name: 'Amara Okafor',
      author_avatar: '/pwa-192x192.png',
      media_url: '/assets/images/trade_smart_earbuds_1795887541425.png',
      media_type: 'photo',
      caption: 'MoonPods Pro Unboxing — 15% Flash Deal on Global Trade 🎧',
      effect: 'Soft Glow',
      likes: [adminId],
      comments: [],
      views_count: 194,
      created_at: iso(-3600000 * 11),
    },
  ];

  const marketProducts: MarketProduct[] = [
    {
      id: 'mkt-earbuds-1',
      title: 'MoonPods Pro ANC Wireless Earbuds',
      category: 'Electronics',
      description: 'Active Noise Cancellation, 36h charging case, studio bass tuned for Afrobeats & creator monitoring.',
      ejemma_price: 45,
      discount_pct: 15,
      flash_deal: true,
      stock: 18,
      ship_regions: 'Africa & Worldwide',
      image_url: '/assets/images/trade_smart_earbuds_1795887541425.png',
      seller_id: amaraId,
      seller_name: 'Amara Okafor',
      seller_avatar: '/pwa-192x192.png',
      created_at: iso(-86400000 * 5),
    },
    {
      id: 'mkt-kit-2',
      title: 'Global Trade Creator Studio Bundle',
      category: 'Creator Gear',
      description: 'Bi-color LED ring kit, lavalier mic, and portable tripod for META-MOON Reels & Stories.',
      ejemma_price: 78,
      discount_pct: 0,
      flash_deal: false,
      stock: 12,
      ship_regions: 'Africa & Worldwide',
      image_url: '/assets/images/global_trade_hero_1795887540937.png',
      seller_id: adminId,
      seller_name: 'Chigozirim Jonathan',
      seller_avatar: '/pwa-192x192.png',
      created_at: iso(-86400000 * 3),
    },
    {
      id: 'mkt-jacket-3',
      title: 'Royal Gold Ankara Heritage Jacket',
      category: 'Fashion',
      description: 'Hand-tailored breathable cotton weave with metallic gold crest trim. Custom sizing available.',
      ejemma_price: 62,
      discount_pct: 10,
      flash_deal: true,
      stock: 9,
      ship_regions: 'Aba · Lagos · Worldwide',
      image_url: '/og-market.jpg',
      seller_id: amaraId,
      seller_name: 'Amara Okafor',
      seller_avatar: '/pwa-192x192.png',
      created_at: iso(-86400000 * 2),
    },
  ];

  const jobs: JobListing[] = [
    {
      id: 'job-creator-1',
      company: 'META-MOON Creator Studio',
      title: 'Short-Form Reels & Motion Editor',
      region: 'global',
      location: 'Global Remote',
      remote: true,
      ejemma_salary: 650,
      salary_period: 'month',
      description: 'Edit daily 9:16 creator Reels with captions, rhythm cuts, and soundtrack mastering. Paid bi-weekly via EJemma Escrow (NGN/USD/USDT).',
      poster_id: adminId,
      poster_name: 'Chigozirim Jonathan',
      applicants: [],
      reports: [],
      created_at: iso(-86400000 * 4),
    },
    {
      id: 'job-trade-2',
      company: 'Biafra & West Africa Trade Guild',
      title: 'Verified Merchant Onboarding Specialist',
      region: 'africa',
      location: 'Lagos / Aba / Accra (Hybrid)',
      remote: true,
      ejemma_salary: 480,
      salary_period: 'month',
      description: 'Verify merchant catalogs, oversee escrow dispatch quality checks, and assist creators settling NGN & GHS payouts.',
      poster_id: amaraId,
      poster_name: 'Amara Okafor',
      applicants: [],
      reports: [],
      created_at: iso(-86400000 * 2),
    },
  ];

  return {
    users: [
      {
        id: adminId,
        email: ADMIN_EMAIL,
        phone: '+2348010000001',
        passwordHash: demoPass,
        fullName: 'Chigozirim Jonathan',
        role: 'admin',
        createdAt: iso(-86400000 * 30),
      },
      {
        id: amaraId,
        email: 'amara@metamoon.sw',
        phone: '+2348010000002',
        passwordHash: demoPass,
        fullName: 'Amara Okafor',
        role: 'member',
        createdAt: iso(-86400000 * 21),
      },
      {
        id: kofiId,
        email: 'kofi@metamoon.sw',
        phone: '+2332410000003',
        passwordHash: demoPass,
        fullName: 'Kofi Mensah',
        role: 'member',
        createdAt: iso(-86400000 * 14),
      },
    ],
    invites: [
      {
        id: 'inv-default-1',
        code: 'MOON-STAR-2026',
        label: 'Founder Community Invite',
        maxUses: 500,
        uses: 2,
        revoked: false,
        createdBy: adminId,
        createdAt: iso(-86400000 * 30),
      },
    ],
    profiles,
    posts,
    stories,
    reels,
    friendships: [
      [adminId, amaraId],
      [adminId, kofiId],
    ],
    friendRequests: [],
    dismissedSuggestions: {},
    userBlocks: {},
    notifications: [
      {
        id: 'notif-seed-1',
        to_user_id: adminId,
        actor_id: amaraId,
        actor_name: 'Amara Okafor',
        actor_avatar: '/pwa-192x192.png',
        type: 'comment',
        title: 'Amara commented on your post',
        content: 'The live WhatsApp preview cards look super crisp when sharing creator posts!',
        post_id: 1,
        comment_id: 101,
        is_read: false,
        created_at: iso(-3600000 * 3),
      },
    ],
    groups,
    pages,
    musicTracks: [],
    marketProducts,
    marketOrders: [],
    jobs,
    payoutMethods: [],
    withdrawals: [],
    walletTransactions: [
      {
        id: 'tx-seed-1',
        user_id: adminId,
        title: 'Creator Monetization Milestone Bonus',
        amount_ejemma: 250,
        payout_currency: 'USD',
        status: 'completed',
        created_at: iso(-86400000 * 6),
      },
      {
        id: 'tx-seed-2',
        user_id: amaraId,
        title: 'Global Trade Verified Seller Credit',
        amount_ejemma: 145,
        payout_currency: 'NGN',
        status: 'completed',
        created_at: iso(-86400000 * 4),
      },
    ],
    exchangeQuotes: [],
    conversations: [
      {
        id: 'conv-seed-1',
        is_group: false,
        participants: [adminId, amaraId],
        theme: '#7025E8',
        wallpaper: 'moon-cosmic',
        e2ee_enabled: false,
        e2ee_requested_by: null,
        e2ee_agreed_by: [],
        updated_at: iso(-3600000 * 2),
        last_message: 'Hey! Just listed the new MoonPods Pro on Global Trade.',
      },
    ],
    chatMessages: [
      {
        id: 'msg-seed-1',
        conversation_id: 'conv-seed-1',
        sender_id: amaraId,
        sender_name: 'Amara Okafor',
        text: 'Hey! Just listed the new MoonPods Pro on Global Trade.',
        e2ee: false,
        delivered_to: [adminId, amaraId],
        read_by: [amaraId],
        created_at: iso(-3600000 * 2),
      },
    ],
    moonieSpaces: {},
    chatKeys: {},
    aiHistory: [],
    birthdayWishes: [],
    advertisers: [],
    adCampaigns: [],
    adFundingIntents: [],
    adEnquiries: [],
    paymentTransactions: [],
    securityIncidents: [],
    aiActionRequests: [],
    ownerAiMessages: [],
    ownerAuditLogs: [],
    nextPostId: 10,
    nextCommentId: 200,
  };
}

function loadDatabase(): DatabaseSchema {
  if (!fs.existsSync(DB_PATH)) {
    const seeded = buildSeedDatabase();
    fs.writeFileSync(DB_PATH, JSON.stringify(seeded, null, 2), 'utf8');
    return seeded;
  }
  try {
    const raw = fs.readFileSync(DB_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Partial<DatabaseSchema>;
    const seed = buildSeedDatabase();
    const merged: DatabaseSchema = { ...seed, ...parsed };
    if (!merged.userBlocks || typeof merged.userBlocks !== 'object') merged.userBlocks = {};
    if (!merged.moonieSpaces || typeof merged.moonieSpaces !== 'object') merged.moonieSpaces = {};
    ensureAdsPaymentArrays(merged);
    ensureSecurityAiArrays(merged);
    // Strict security invariant: ordinary accounts can NEVER retain admin privilege
    for (const u of merged.users) {
      u.role = enforceStrictRoleForUser(u);
    }
    return merged;
  } catch {
    const seeded = buildSeedDatabase();
    fs.writeFileSync(DB_PATH, JSON.stringify(seeded, null, 2), 'utf8');
    return seeded;
  }
}

const db: DatabaseSchema = loadDatabase();

function saveDatabase(): void {
  const tmpPath = `${DB_PATH}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmpPath, DB_PATH);
}

const otpStore = new Map<string, OtpPending>();

// ==================== LIVE FX CACHE (FRANKFURTER) ====================

interface FxSnapshot {
  rates: Record<string, number>;
  currencies: Array<{ iso_code: string; name: string }>;
  date: string;
  provider: string;
  fetchedAt: number;
}

let fxCache: FxSnapshot | null = null;

async function getServerFxRates(force = false): Promise<FxSnapshot> {
  if (!force && fxCache && Date.now() - fxCache.fetchedAt < 600000) {
    return fxCache;
  }
  try {
    const [rr, cr] = await Promise.all([
      fetch('https://api.frankfurter.dev/v2/rates?base=USD'),
      fetch('https://api.frankfurter.dev/v2/currencies'),
    ]);
    if (rr.ok && cr.ok) {
      const rows = (await rr.json()) as Array<{ base: string; quote: string; rate: number; date: string }>;
      const currencies = (await cr.json()) as Array<{ iso_code: string; name: string }>;
      if (Array.isArray(rows) && rows.length) {
        const rates: Record<string, number> = { USD: 1 };
        for (const r of rows) {
          if (r.base === 'USD' && r.quote && Number(r.rate) > 0) {
            rates[r.quote] = Number(r.rate);
          }
        }
        if (!rates.NGN) rates.NGN = 1600;
        if (!rates.GHS) rates.GHS = 15.6;
        fxCache = {
          rates,
          currencies: Array.isArray(currencies) ? currencies : [],
          date: rows[0]?.date || new Date().toISOString().slice(0, 10),
          provider: 'Frankfurter',
          fetchedAt: Date.now(),
        };
        return fxCache;
      }
    }
  } catch {
    // Fallback to reference rates when offline/sandboxed
  }
  const fallback: FxSnapshot = {
    rates: { USD: 1, NGN: 1600, GHS: 15.6, GBP: 0.79, EUR: 0.92, CAD: 1.38, ZAR: 18.2, KES: 129 },
    currencies: [
      { iso_code: 'USD', name: 'US Dollar' },
      { iso_code: 'NGN', name: 'Nigerian Naira' },
      { iso_code: 'GHS', name: 'Ghanaian Cedi' },
      { iso_code: 'GBP', name: 'British Pound' },
      { iso_code: 'EUR', name: 'Euro' },
      { iso_code: 'CAD', name: 'Canadian Dollar' },
      { iso_code: 'ZAR', name: 'South African Rand' },
      { iso_code: 'KES', name: 'Kenyan Shilling' },
    ],
    date: new Date().toISOString().slice(0, 10),
    provider: 'Reference FX',
    fetchedAt: Date.now(),
  };
  fxCache = fallback;
  return fallback;
}

// ==================== PURE-NODE 1200x630 PNG OG IMAGE GENERATOR ====================

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf: Buffer): number {
  let c = -1;
  for (let i = 0; i < buf.length; i++) {
    c = (c >>> 8) ^ CRC_TABLE[(c ^ buf[i]) & 0xff];
  }
  return (c ^ -1) >>> 0;
}

function pngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const t = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}

function encodeRgbaPng(width: number, height: number, rgba: Buffer): Buffer {
  const raw = Buffer.alloc((width * 4 + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowOff = y * (width * 4 + 1);
    raw[rowOff] = 0;
    rgba.copy(raw, rowOff + 1, y * width * 4, (y + 1) * width * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const compressed = zlib.deflateSync(raw, { level: 4 });
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', compressed),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

// 5x7 crisp bitmap glyphs for legible social link preview cards
const FONT_5X7: Record<string, string[]> = {
  A: ['01110', '10001', '10001', '11111', '10001', '10001', '10001'],
  B: ['11110', '10001', '10001', '11110', '10001', '10001', '11110'],
  C: ['01110', '10001', '10000', '10000', '10000', '10001', '01110'],
  D: ['11110', '10001', '10001', '10001', '10001', '10001', '11110'],
  E: ['11111', '10000', '10000', '11110', '10000', '10000', '11111'],
  F: ['11111', '10000', '10000', '11110', '10000', '10000', '10000'],
  G: ['01110', '10001', '10000', '10111', '10001', '10001', '01110'],
  H: ['10001', '10001', '10001', '11111', '10001', '10001', '10001'],
  I: ['11111', '00100', '00100', '00100', '00100', '00100', '11111'],
  J: ['00111', '00010', '00010', '00010', '10010', '10010', '01100'],
  K: ['10001', '10010', '10100', '11000', '10100', '10010', '10001'],
  L: ['10000', '10000', '10000', '10000', '10000', '10000', '11111'],
  M: ['10001', '11011', '10101', '10101', '10001', '10001', '10001'],
  N: ['10001', '11001', '10101', '10011', '10001', '10001', '10001'],
  O: ['01110', '10001', '10001', '10001', '10001', '10001', '01110'],
  P: ['11110', '10001', '10001', '11110', '10000', '10000', '10000'],
  Q: ['01110', '10001', '10001', '10001', '10101', '10010', '01101'],
  R: ['11110', '10001', '10001', '11110', '10100', '10010', '10001'],
  S: ['01111', '10000', '10000', '01110', '00001', '00001', '11110'],
  T: ['11111', '00100', '00100', '00100', '00100', '00100', '00100'],
  U: ['10001', '10001', '10001', '10001', '10001', '10001', '01110'],
  V: ['10001', '10001', '10001', '10001', '10001', '01010', '00100'],
  W: ['10001', '10001', '10001', '10101', '10101', '11011', '10001'],
  X: ['10001', '10001', '01010', '00100', '01010', '10001', '10001'],
  Y: ['10001', '10001', '01010', '00100', '00100', '00100', '00100'],
  Z: ['11111', '00001', '00010', '00100', '01000', '10000', '11111'],
  a: ['00000', '00000', '01110', '00001', '01111', '10001', '01111'],
  b: ['10000', '10000', '11110', '10001', '10001', '10001', '11110'],
  c: ['00000', '00000', '01110', '10000', '10000', '10001', '01110'],
  d: ['00001', '00001', '01111', '10001', '10001', '10001', '01111'],
  e: ['00000', '00000', '01110', '10001', '11111', '10000', '01110'],
  f: ['00110', '01000', '11100', '01000', '01000', '01000', '01000'],
  g: ['00000', '00000', '01111', '10001', '01111', '00001', '01110'],
  h: ['10000', '10000', '11110', '10001', '10001', '10001', '10001'],
  i: ['00100', '00000', '01100', '00100', '00100', '00100', '01110'],
  j: ['00010', '00000', '00110', '00010', '00010', '10010', '01100'],
  k: ['10000', '10000', '10010', '10100', '11000', '10100', '10010'],
  l: ['01100', '00100', '00100', '00100', '00100', '00100', '01110'],
  m: ['00000', '00000', '11010', '10101', '10101', '10001', '10001'],
  n: ['00000', '00000', '11110', '10001', '10001', '10001', '10001'],
  o: ['00000', '00000', '01110', '10001', '10001', '10001', '01110'],
  p: ['00000', '00000', '11110', '10001', '11110', '10000', '10000'],
  q: ['00000', '00000', '01111', '10001', '01111', '00001', '00001'],
  r: ['00000', '00000', '10110', '11001', '10000', '10000', '10000'],
  s: ['00000', '00000', '01111', '10000', '01110', '00001', '11110'],
  t: ['01000', '01000', '11100', '01000', '01000', '01001', '00110'],
  u: ['00000', '00000', '10001', '10001', '10001', '10011', '01101'],
  v: ['00000', '00000', '10001', '10001', '10001', '01010', '00100'],
  w: ['00000', '00000', '10001', '10001', '10101', '10101', '01010'],
  x: ['00000', '00000', '10001', '01010', '00100', '01010', '10001'],
  y: ['00000', '00000', '10001', '10001', '01111', '00001', '01110'],
  z: ['00000', '00000', '11111', '00010', '00100', '01000', '11111'],
  '0': ['01110', '10001', '10011', '10101', '11001', '10001', '01110'],
  '1': ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
  '2': ['01110', '10001', '00001', '00110', '01000', '10000', '11111'],
  '3': ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
  '4': ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
  '5': ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
  '6': ['01110', '10000', '10000', '11110', '10001', '10001', '01110'],
  '7': ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
  '8': ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
  '9': ['01110', '10001', '10001', '01111', '00001', '00001', '01110'],
  ' ': ['00000', '00000', '00000', '00000', '00000', '00000', '00000'],
  '.': ['00000', '00000', '00000', '00000', '00000', '01100', '01100'],
  ',': ['00000', '00000', '00000', '00000', '00100', '00100', '01000'],
  ':': ['00000', '01100', '01100', '00000', '01100', '01100', '00000'],
  '-': ['00000', '00000', '00000', '11111', '00000', '00000', '00000'],
  '|': ['00100', '00100', '00100', '00100', '00100', '00100', '00100'],
  '/': ['00001', '00010', '00010', '00100', '01000', '01000', '10000'],
  '+': ['00000', '00100', '00100', '11111', '00100', '00100', '00000'],
  '!': ['00100', '00100', '00100', '00100', '00100', '00000', '00100'],
  '?': ['01110', '10001', '00001', '00110', '00100', '00000', '00100'],
  '$': ['00100', '01111', '10100', '01110', '00101', '11110', '00100'],
  '%': ['11001', '11010', '00010', '00100', '01000', '01011', '10011'],
  '@': ['01110', '10001', '10111', '10101', '10111', '10000', '01110'],
  '#': ['01010', '01010', '11111', '01010', '11111', '01010', '01010'],
  '&': ['01100', '10010', '10100', '01000', '10101', '10010', '01101'],
  "'": ['00100', '00100', '01000', '00000', '00000', '00000', '00000'],
  '(': ['00010', '00100', '01000', '01000', '01000', '00100', '00010'],
  ')': ['01000', '00100', '00010', '00010', '00010', '00100', '01000'],
};

function sanitizeOgText(raw: string): string {
  return String(raw || '')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function wrapText(text: string, maxChars: number, maxLines: number): string[] {
  const clean = sanitizeOgText(text);
  if (!clean) return [];
  const words = clean.split(' ');
  const lines: string[] = [];
  let current = '';
  for (const w of words) {
    if (!current) {
      current = w.slice(0, maxChars);
    } else if (current.length + 1 + w.length <= maxChars) {
      current += ' ' + w;
    } else {
      lines.push(current);
      if (lines.length >= maxLines) break;
      current = w.slice(0, maxChars);
    }
  }
  if (current && lines.length < maxLines) {
    lines.push(current);
  }
  if (lines.length === maxLines && words.join(' ').length > lines.join(' ').length) {
    const last = lines[maxLines - 1];
    lines[maxLines - 1] = (last.length > maxChars - 3 ? last.slice(0, maxChars - 3) : last) + '...';
  }
  return lines;
}

function drawText(
  buf: Buffer,
  width: number,
  height: number,
  text: string,
  startX: number,
  startY: number,
  scale: number,
  r: number,
  g: number,
  b: number
): void {
  const clean = sanitizeOgText(text);
  let cursorX = startX;
  const charAdv = 6 * scale;
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    const glyph = FONT_5X7[ch] || FONT_5X7[ch.toUpperCase()] || FONT_5X7[' '];
    for (let gy = 0; gy < 7; gy++) {
      const row = glyph[gy];
      for (let gx = 0; gx < 5; gx++) {
        if (row[gx] !== '1') continue;
        for (let sy = 0; sy < scale; sy++) {
          const py = startY + gy * scale + sy;
          if (py < 0 || py >= height) continue;
          for (let sx = 0; sx < scale; sx++) {
            const px = cursorX + gx * scale + sx;
            if (px < 0 || px >= width) continue;
            const idx = (py * width + px) * 4;
            buf[idx] = r;
            buf[idx + 1] = g;
            buf[idx + 2] = b;
            buf[idx + 3] = 255;
          }
        }
      }
    }
    cursorX += charAdv;
  }
}

function drawRoundedPill(
  buf: Buffer,
  width: number,
  height: number,
  x: number,
  y: number,
  w: number,
  h: number,
  radius: number,
  fill: [number, number, number],
  border: [number, number, number]
): void {
  const xEnd = Math.min(width - 1, x + w);
  const yEnd = Math.min(height - 1, y + h);
  for (let py = Math.max(0, y); py <= yEnd; py++) {
    for (let px = Math.max(0, x); px <= xEnd; px++) {
      let dx = 0;
      let dy = 0;
      if (px < x + radius) dx = x + radius - px;
      else if (px > x + w - radius) dx = px - (x + w - radius);
      if (py < y + radius) dy = y + radius - py;
      else if (py > y + h - radius) dy = py - (y + h - radius);
      const dist = Math.hypot(dx, dy);
      if (dist > radius) continue;
      const idx = (py * width + px) * 4;
      const isEdge = dist > radius - 2.2 || px <= x + 1 || px >= x + w - 1 || py <= y + 1 || py >= y + h - 1;
      const [cr, cg, cb] = isEdge ? border : fill;
      buf[idx] = cr;
      buf[idx + 1] = cg;
      buf[idx + 2] = cb;
      buf[idx + 3] = 255;
    }
  }
}

function renderOgCardPng(opts: {
  badge: string;
  title: string;
  subtitle: string;
  snippet: string;
  footer: string;
  accent?: 'gold' | 'violet' | 'emerald' | 'cyan';
}): Buffer {
  const W = 1200;
  const H = 630;
  const buf = Buffer.alloc(W * H * 4);

  const accentRgb: Record<string, [number, number, number]> = {
    gold: [255, 215, 0],
    violet: [167, 139, 250],
    emerald: [52, 211, 153],
    cyan: [56, 189, 248],
  };
  const [ar, ag, ab] = accentRgb[opts.accent || 'gold'] || accentRgb.gold;

  // Background gradient + cosmic glow + moon emblem
  for (let y = 0; y < H; y++) {
    const ty = y / H;
    for (let x = 0; x < W; x++) {
      const tx = x / W;
      let r = Math.round(7 + 22 * tx + 10 * ty);
      let g = Math.round(10 + 14 * tx + 14 * ty);
      let b = Math.round(30 + 42 * tx + 24 * (1 - ty));

      // Glow behind moon crest top-right
      const dGlow = Math.hypot(x - 1020, y - 165);
      if (dGlow < 260) {
        const k = (1 - dGlow / 260) * 0.38;
        r = Math.min(255, Math.round(r + ar * k));
        g = Math.min(255, Math.round(g + ag * k));
        b = Math.min(255, Math.round(b + ab * k));
      }

      // Bottom glow
      const dGlow2 = Math.hypot(x - 180, y - 540);
      if (dGlow2 < 240) {
        const k = (1 - dGlow2 / 240) * 0.25;
        r = Math.min(255, Math.round(r + 66 * k));
        g = Math.min(255, Math.round(g + 135 * k));
        b = Math.min(255, Math.round(b + 245 * k));
      }

      // Golden crescent moon emblem top-right
      const dMoon = Math.hypot(x - 1025, y - 165);
      const dCut = Math.hypot(x - 1068, y - 138);
      if (dMoon < 92 && dCut > 74) {
        r = 255;
        g = 218;
        b = 45;
      }
      // Small star beside moon
      if (Math.hypot(x - 1085, y - 105) < 10) {
        r = 255;
        g = 244;
        b = 175;
      }

      // Outer border card frame
      if (x < 24 || x > W - 25 || y < 24 || y > H - 25) {
        r = Math.round(r * 0.65);
        g = Math.round(g * 0.65);
        b = Math.round(b * 0.65);
      } else if (x <= 26 || x >= W - 27 || y <= 26 || y >= H - 27) {
        r = ar;
        g = ag;
        b = ab;
      }

      const idx = (y * W + x) * 4;
      buf[idx] = r;
      buf[idx + 1] = g;
      buf[idx + 2] = b;
      buf[idx + 3] = 255;
    }
  }

  // Category Pill Badge
  const badgeText = sanitizeOgText(opts.badge || 'META-MOON S.W').toUpperCase().slice(0, 26);
  const pillW = Math.max(220, badgeText.length * 18 + 56);
  drawRoundedPill(buf, W, H, 68, 66, pillW, 54, 24, [24, 27, 64], [ar, ag, ab]);
  drawText(buf, W, H, badgeText, 96, 82, 3, ar, ag, ab);

  // Author / Subtitle line
  if (opts.subtitle) {
    drawText(buf, W, H, sanitizeOgText(opts.subtitle).slice(0, 44), 70, 148, 3, 147, 197, 253);
  }

  // Main Headline (up to 3 wrapped lines at scale 6 => 42px glyph height)
  const titleLines = wrapText(opts.title || 'META-MOON S.W', 25, 3);
  let yCursor = opts.subtitle ? 202 : 165;
  for (const line of titleLines) {
    drawText(buf, W, H, line, 70, yCursor, 6, 255, 255, 255);
    yCursor += 60;
  }

  // Content Snippet (up to 2 wrapped lines at scale 3)
  const snipLines = wrapText(opts.snippet || '', 50, 2);
  let sy = Math.max(yCursor + 18, 415);
  for (const sl of snipLines) {
    drawText(buf, W, H, sl, 70, sy, 3, 203, 213, 225);
    sy += 34;
  }

  // Bottom bar strip
  drawRoundedPill(buf, W, H, 68, 522, W - 136, 56, 16, [18, 22, 54], [79, 70, 229]);
  drawText(buf, W, H, sanitizeOgText(opts.footer || 'META-MOON S.W  |  Tap to view live preview & join').slice(0, 56), 92, 540, 3, 253, 224, 71);

  return encodeRgbaPng(W, H, buf);
}

// ==================== DYNAMIC SHARE PREVIEW METADATA RESOLVER ====================

interface SharePreviewMeta {
  type:
    | 'home'
    | 'feed'
    | 'reels'
    | 'stories'
    | 'profile'
    | 'marketplace'
    | 'groups'
    | 'messenger'
    | 'jobs'
    | 'ai'
    | 'notifications'
    | 'wallet'
    | 'live'
    | 'advertise'
    | 'post'
    | 'reel'
    | 'story'
    | 'group'
    | 'page'
    | 'market'
    | 'job'
    | 'invite';
  id: string;
  title: string;
  description: string;
  authorName: string;
  authorAvatar: string;
  badge: string;
  stats: string;
  imageUrl: string;
  canonicalPath: string;
  ogType: string;
  robots?: string;
  accent: 'gold' | 'violet' | 'emerald' | 'cyan';
  extra?: Record<string, unknown>;
}

const SECTION_PREVIEWS: Record<string, SharePreviewMeta> = {
  home: {
    type: 'home',
    id: 'home',
    title: 'Sign Up & Join the META-MOONIEVERSE Social World',
    description: 'Explore the META-MOON-SW social universe. Sign up and join the META-MOONIEVERSE — connect, create, share and earn.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'META-MOON-SW',
    stats: 'Connect · Create · Share · Earn',
    imageUrl: '/og-metamoon.jpg',
    canonicalPath: '/',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'gold',
  },
  feed: {
    type: 'feed',
    id: 'feed',
    title: 'Home Feed · META-MOON-SW',
    description: 'A lively, photo-first social feed with multi-photo walls, Moonie reactions, and community updates.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'HOME FEED',
    stats: 'Photo-first social walls & Moonie reactions',
    imageUrl: '/og-feed.jpg',
    canonicalPath: '/feed',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'gold',
  },
  reels: {
    type: 'reels',
    id: 'reels',
    title: 'Reels · META-MOON-SW',
    description: 'Full-screen creator moments — watch and publish vertical Reels with studio effects, music, and AI voiceovers.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'REELS STUDIO',
    stats: 'Studio Effects · Music · AI Voiceovers',
    imageUrl: '/og-reel.jpg',
    canonicalPath: '/reels',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'violet',
  },
  stories: {
    type: 'stories',
    id: 'stories',
    title: 'Stories · META-MOON-SW',
    description: 'Fast, expressive, tap-through 24-hour photo and video updates with instant reactions and Story Archive.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: '24H STORIES',
    stats: 'Instant Reactions · Story Archive',
    imageUrl: '/og-story.jpg',
    canonicalPath: '/stories',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'gold',
  },
  profile: {
    type: 'profile',
    id: 'profile',
    title: 'Creator Profiles · META-MOON-SW',
    description: 'Personal walls, verified Moonie badges, creator galleries, followers, and Pro Creator analytics.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'CREATOR PROFILES',
    stats: 'Personal Walls · Galleries · Analytics',
    imageUrl: '/og-profile.jpg',
    canonicalPath: '/profile',
    ogType: 'profile',
    robots: 'index, follow',
    accent: 'violet',
  },
  marketplace: {
    type: 'marketplace',
    id: 'marketplace',
    title: 'Global Trade Marketplace · META-MOON-SW',
    description: 'Buy and sell across Africa and the world with EJemma escrow buyer protection.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'GLOBAL TRADE',
    stats: 'Escrow-Protected Commerce',
    imageUrl: '/og-market.jpg',
    canonicalPath: '/marketplace',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'emerald',
  },
  groups: {
    type: 'groups',
    id: 'groups',
    title: 'Groups & Communities · META-MOON-SW',
    description: 'Public and private MoonieVerse groups, Birthday Month circles, and creator communities.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'COMMUNITIES',
    stats: 'Public & Private Circles',
    imageUrl: '/og-group.jpg',
    canonicalPath: '/groups',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'violet',
  },
  messenger: {
    type: 'messenger',
    id: 'messenger',
    title: 'Messenger · META-MOON-SW',
    description: 'End-to-end encrypted real-time conversations, voice notes, photos, and live rooms.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'E2EE MESSENGER',
    stats: 'Encrypted Chat · Voice · Media',
    imageUrl: '/og-messenger.jpg',
    canonicalPath: '/messenger',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'cyan',
  },
  jobs: {
    type: 'jobs',
    id: 'jobs',
    title: 'Verified Jobs Board · META-MOON-SW',
    description: 'Zero upfront-fee creative, tech, and global remote opportunities backed by EJemma escrow.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'VERIFIED JOBS',
    stats: 'Scam-Free Global Opportunities',
    imageUrl: '/og-job.jpg',
    canonicalPath: '/jobs',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'emerald',
  },
  ai: {
    type: 'ai',
    id: 'ai',
    title: 'META-MOON AI · Smart Creator Assistant',
    description: 'Generate ready-to-publish posts, three distinct captions, Story ideas, replies, and trade copy.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'MOONIE ASSISTANT',
    stats: 'Posts · 3 Captions · Stories · Trade',
    imageUrl: '/og-ai.jpg',
    canonicalPath: '/ai',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'violet',
  },
  notifications: {
    type: 'notifications',
    id: 'notifications',
    title: 'Notifications · META-MOON-SW',
    description: 'Real-time Moonie reactions, friend requests, Story replies, and Marketplace updates.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'ACTIVITY & ALERTS',
    stats: 'Instant Social Alerts',
    imageUrl: '/og-notifications.jpg',
    canonicalPath: '/notifications',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'gold',
  },
  wallet: {
    type: 'wallet',
    id: 'wallet',
    title: 'EJemma Wallet & Exchange · META-MOON-SW',
    description: 'Track creator earnings, FX reference converter (1 EJ = US$1.00 internal unit), and Exchange Bank.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'INTERNAL ACCOUNTING UNIT',
    stats: '1 EJ = US$1.00 Internal Unit',
    imageUrl: '/og-wallet.jpg',
    canonicalPath: '/wallet',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'gold',
  },
  live: {
    type: 'live',
    id: 'live',
    title: 'Live & Video Studio · META-MOON-SW',
    description: 'Launch live creator broadcasts and real-time video sessions across the MoonieVerse.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'LIVE & VIDEO',
    stats: 'Real-Time Creator Broadcasts',
    imageUrl: '/og-live.jpg',
    canonicalPath: '/live',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'cyan',
  },
  advertise: {
    type: 'advertise',
    id: 'advertise',
    title: 'Advertise with META-MOON-SW',
    description: 'Launch native Feed, Stories, and Reels Sponsored campaigns across Africa and the global Moon community.',
    authorName: 'META-MOON-SW',
    authorAvatar: '/pwa-192x192.png',
    badge: 'SPONSORED ADS',
    stats: 'Native Feed, Stories & Reels Ads',
    imageUrl: '/og-system.jpg',
    canonicalPath: '/advertise',
    ogType: 'website',
    robots: 'index, follow',
    accent: 'gold',
  },
};

function isValidPublicPreviewMedia(url?: string): boolean {
  const s = String(url || '').trim();
  if (!s) return false;
  if (s.startsWith('data:') || s.startsWith('blob:') || s.startsWith('idb-media://')) return false;
  if (s === '/pwa-192x192.png' || s === '/apple-touch-icon.png' || s === '/og-metamoon.png' || s === '/og-metamoon.jpg') return false;
  return /^https?:\/\//i.test(s) || s.startsWith('/');
}

function getOriginFromRequest(req: Request): string {
  const configured = String(process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (configured && /^https?:\/\//i.test(configured) && !configured.includes('MY_APP_URL')) {
    return configured;
  }
  const proto = (req.get('x-forwarded-proto') || req.protocol || 'https').split(',')[0].trim();
  const host = (req.get('x-forwarded-host') || req.get('host') || `localhost:${PORT}`).split(',')[0].trim();
  return `${proto}://${host}`;
}

function resolveSharePreview(typeRaw: string, idRaw: string): SharePreviewMeta {
  const type = String(typeRaw || 'home').toLowerCase();
  const id = String(idRaw || '').trim();
  const idLower = id.toLowerCase();

  if (type === 'section') {
    const alias: Record<string, string> = { ejemma: 'wallet', earnings: 'wallet', exchange: 'wallet', 'ai-command': 'ai', invite: 'home' };
    const key = alias[idLower] || idLower;
    if (SECTION_PREVIEWS[key]) return SECTION_PREVIEWS[key];
  }
  if (SECTION_PREVIEWS[type] && (!id || id === 'home' || id === type)) {
    return SECTION_PREVIEWS[type];
  }

  if (type === 'post' && id) {
    const post = db.posts.find((p) => String(p.id) === id);
    if (post) {
      const priv = String(post.privacy || 'Public').toLowerCase();
      if (priv !== 'public') {
        return {
          type: 'post',
          id: String(post.id),
          title: 'Private Post · META-MOON-SW',
          description: 'Sign up or log in to META-MOON-SW to view this shared post.',
          authorName: 'META-MOON-SW',
          authorAvatar: '/pwa-192x192.png',
          badge: 'PRIVATE POST',
          stats: 'Members only',
          imageUrl: '/og-system.jpg',
          canonicalPath: `/post/${encodeURIComponent(String(post.id))}`,
          ogType: 'article',
          robots: 'noindex, nofollow',
          accent: 'gold',
        };
      }
      const cap = (post.caption || '').trim() || 'Shared a Moon Post on META-MOON-SW';
      const title = `${post.user_name}: "${cap.slice(0, 68)}${cap.length > 68 ? '...' : ''}"`;
      const reactCnt = (post.reactions_list || []).length;
      const commCnt = (post.comments || []).length;
      const stats = `${post.views_count || 0} views · ${reactCnt} reactions · ${commCnt} comments`;
      const mediaImg = isValidPublicPreviewMedia(post.post_photos?.[0]?.photo_url)
        ? post.post_photos[0].photo_url
        : isValidPublicPreviewMedia(post.author_avatar)
        ? post.author_avatar
        : '/og-feed.jpg';
      return {
        type: 'post',
        id: String(post.id),
        title,
        description: `${cap.slice(0, 175)}${cap.length > 175 ? '...' : ''} — View full post & comments on META-MOON-SW.`,
        authorName: post.user_name,
        authorAvatar: post.author_avatar || '/pwa-192x192.png',
        badge: 'MOON POST',
        stats,
        imageUrl: mediaImg,
        canonicalPath: `/post/${encodeURIComponent(String(post.id))}`,
        ogType: 'article',
        robots: 'index, follow',
        accent: 'gold',
        extra: {
          caption: post.caption,
          views_count: post.views_count || 0,
          reactions_count: reactCnt,
          comments_count: commCnt,
          has_photo: Boolean(post.post_photos?.length),
        },
      };
    }
  }

  if (type === 'profile' && id) {
    const prof = db.profiles[id] || Object.values(db.profiles).find((p) => p.username.toLowerCase() === id.toLowerCase());
    if (prof) {
      const fullName = `${prof.first_name || ''} ${prof.last_name || ''}`.trim() || 'Moon Creator';
      const myPostsCount = db.posts.filter((p) => p.user_id === prof.id).length;
      const myReelsCount = db.reels.filter((r) => r.user_id === prof.id).length;
      const avatarOrCover = isValidPublicPreviewMedia(prof.avatar_url)
        ? prof.avatar_url
        : isValidPublicPreviewMedia(prof.cover_url)
        ? prof.cover_url
        : '/og-profile.jpg';
      return {
        type: 'profile',
        id: prof.id,
        title: `${fullName} (@${prof.username}) on META-MOON-SW`,
        description: `${prof.bio || 'Creator on META-MOON-SW'} · ${prof.lives_in || 'Global'} · ${myPostsCount} posts, ${myReelsCount} Reels.`,
        authorName: fullName,
        authorAvatar: prof.avatar_url || '/pwa-192x192.png',
        badge: 'CREATOR PROFILE',
        stats: `${prof.category || 'Creator'} · ${myPostsCount} posts · ${myReelsCount} reels`,
        imageUrl: avatarOrCover,
        canonicalPath: `/u/${encodeURIComponent(prof.id)}`,
        ogType: 'profile',
        robots: 'index, follow',
        accent: 'violet',
        extra: {
          first_name: prof.first_name,
          last_name: prof.last_name,
          username: prof.username,
          lives_in: prof.lives_in,
          category: prof.category,
        },
      };
    }
  }

  if (type === 'story' && id) {
    const story = db.stories.find((s) => String(s.id) === id);
    if (story) {
      const expired = story.expires_at ? Date.parse(story.expires_at) <= Date.now() : false;
      if (story.archived || expired) {
        return {
          type: 'story',
          id: story.id,
          title: 'Story Unavailable · META-MOON-SW',
          description: 'This 24-hour Story has expired or is private. Sign up or log in to explore live Stories on META-MOON-SW.',
          authorName: 'META-MOON-SW',
          authorAvatar: '/pwa-192x192.png',
          badge: '24H STORIES',
          stats: 'Story expired',
          imageUrl: '/og-story.jpg',
          canonicalPath: `/story/${encodeURIComponent(story.id)}`,
          ogType: 'website',
          robots: 'noindex, nofollow',
          accent: 'gold',
        };
      }
      const cover = story.media_type !== 'video' && isValidPublicPreviewMedia(story.media_url) ? story.media_url : '/og-story.jpg';
      return {
        type: 'story',
        id: story.id,
        title: `${story.user_name}'s Story · META-MOON-SW`,
        description: `${(story.caption || `View ${story.user_name}'s active 24h Story on META-MOON-SW.`).slice(0, 165)}`,
        authorName: story.user_name,
        authorAvatar: story.author_avatar || '/pwa-192x192.png',
        badge: '24H STORY',
        stats: story.effect || 'Live Story',
        imageUrl: cover,
        canonicalPath: `/story/${encodeURIComponent(story.id)}`,
        ogType: 'article',
        robots: 'index, follow',
        accent: 'gold',
      };
    }
  }

  if (type === 'reel' && id) {
    const reel = db.reels.find((r) => String(r.id) === id);
    if (reel) {
      const cap = (reel.caption || '').trim() || 'Watch this Reel on META-MOON-SW';
      const cover = reel.media_type === 'photo' && isValidPublicPreviewMedia(reel.media_url) ? reel.media_url : '/og-reel.jpg';
      return {
        type: 'reel',
        id: reel.id,
        title: `Reel by ${reel.user_name}: ${cap.slice(0, 64)}`,
        description: `${cap.slice(0, 160)} — ${reel.views_count || 0} views, ${(reel.likes || []).length} likes on META-MOON-SW.`,
        authorName: reel.user_name,
        authorAvatar: reel.author_avatar || '/pwa-192x192.png',
        badge: 'MOON REEL',
        stats: `${reel.views_count || 0} views · ${(reel.likes || []).length} likes · ${reel.effect || 'Original'}`,
        imageUrl: cover,
        canonicalPath: `/reel/${encodeURIComponent(reel.id)}`,
        ogType: 'video.other',
        robots: 'index, follow',
        accent: 'cyan',
        extra: {
          caption: reel.caption,
          effect: reel.effect,
          views_count: reel.views_count || 0,
          likes_count: (reel.likes || []).length,
        },
      };
    }
  }

  if (type === 'market' && id) {
    const item = db.marketProducts.find((m) => m.id === id);
    if (item) {
      const ngn = Math.round(item.ejemma_price * 1600).toLocaleString('en-NG');
      return {
        type: 'market',
        id: item.id,
        title: `${item.title} — ${item.ejemma_price} EJ ($${item.ejemma_price} USD)`,
        description: `${item.description} · Ships to ${item.ship_regions}. Escrow-protected purchase on META-MOON Global Trade (~NGN ${ngn}).`,
        authorName: item.seller_name,
        authorAvatar: item.seller_avatar || '/pwa-192x192.png',
        badge: 'GLOBAL TRADE',
        stats: `$${item.ejemma_price} USD · NGN ${ngn} · Escrow Protected`,
        imageUrl: isValidPublicPreviewMedia(item.image_url) ? item.image_url : '/og-market.jpg',
        canonicalPath: `/market/${encodeURIComponent(item.id)}`,
        ogType: 'product',
        robots: 'index, follow',
        accent: 'emerald',
        extra: {
          ejemma_price: item.ejemma_price,
          category: item.category,
          ship_regions: item.ship_regions,
        },
      };
    }
  }

  if (type === 'job' && id) {
    const job = db.jobs.find((j) => j.id === id);
    if (job) {
      return {
        type: 'job',
        id: job.id,
        title: `${job.title} at ${job.company} (${job.ejemma_salary} EJ/${job.salary_period})`,
        description: `${job.location} · Verified Scam-Free Escrow Job: ${job.description.slice(0, 150)}`,
        authorName: job.company,
        authorAvatar: '/pwa-192x192.png',
        badge: 'VERIFIED JOB',
        stats: `${job.ejemma_salary} EJEMMA/${job.salary_period} · ${job.location}`,
        imageUrl: '/og-job.jpg',
        canonicalPath: `/job/${encodeURIComponent(job.id)}`,
        ogType: 'article',
        robots: 'index, follow',
        accent: 'emerald',
        extra: {
          company: job.company,
          location: job.location,
          salary: job.ejemma_salary,
          period: job.salary_period,
        },
      };
    }
  }

  if (type === 'group' && id) {
    const grp = db.groups.find((g) => g.id === id);
    if (grp) {
      if (grp.privacy === 'Private') {
        return {
          type: 'group',
          id: grp.id,
          title: 'Private Group · META-MOON-SW',
          description: 'Sign up or request membership on META-MOON-SW to view this private community.',
          authorName: 'META-MOON-SW',
          authorAvatar: '/pwa-192x192.png',
          badge: 'PRIVATE GROUP',
          stats: 'Members only',
          imageUrl: '/og-group.jpg',
          canonicalPath: `/group/${encodeURIComponent(grp.id)}`,
          ogType: 'website',
          robots: 'noindex, nofollow',
          accent: 'violet',
        };
      }
      return {
        type: 'group',
        id: grp.id,
        title: `${grp.name} — META-MOON Group`,
        description: `${grp.description} · ${(grp.member_ids || []).length} members (${grp.privacy} Group).`,
        authorName: grp.category,
        authorAvatar: grp.cover_url || '/og-group.jpg',
        badge: grp.is_birthday_group ? 'BIRTHDAY GROUP' : 'MOON GROUP',
        stats: `${(grp.member_ids || []).length} members · ${grp.privacy}`,
        imageUrl: isValidPublicPreviewMedia(grp.cover_url) ? grp.cover_url : '/og-group.jpg',
        canonicalPath: `/group/${encodeURIComponent(grp.id)}`,
        ogType: 'website',
        robots: 'index, follow',
        accent: 'violet',
      };
    }
  }

  if (type === 'page' && id) {
    const pg = db.pages.find((p) => p.id === id);
    if (pg) {
      const pgImg = isValidPublicPreviewMedia(pg.cover_url)
        ? pg.cover_url
        : isValidPublicPreviewMedia(pg.avatar_url)
        ? pg.avatar_url
        : '/og-system.jpg';
      return {
        type: 'page',
        id: pg.id,
        title: `${pg.name} — Verified META-MOON Page`,
        description: `${pg.bio || pg.description} · ${(pg.followers || []).length} followers.`,
        authorName: pg.category,
        authorAvatar: pg.avatar_url || '/pwa-192x192.png',
        badge: 'CREATOR PAGE',
        stats: `${(pg.followers || []).length} followers · ${(pg.likes || []).length} likes`,
        imageUrl: pgImg,
        canonicalPath: `/page/${encodeURIComponent(pg.id)}`,
        ogType: 'website',
        robots: 'index, follow',
        accent: 'gold',
      };
    }
  }

  if (type === 'invite' && id) {
    return {
      type: 'invite',
      id,
      title: `You're invited to META-MOON-SW (Code: ${id.toUpperCase()})`,
      description: `Use invite code ${id.toUpperCase()} to register on META-MOON-SW — Sign Up & Join the META-MOONIEVERSE Social World.`,
      authorName: 'Community Invite',
      authorAvatar: '/pwa-192x192.png',
      badge: 'PRIVATE INVITE',
      stats: `Invite Code: ${id.toUpperCase()}`,
      imageUrl: '/og-metamoon.jpg',
      canonicalPath: `/invite/${encodeURIComponent(id.toUpperCase())}`,
      ogType: 'website',
      robots: 'index, follow',
      accent: 'gold',
    };
  }

  return SECTION_PREVIEWS.home;
}

function detectShareRouteFromReq(req: Request): { type: string; id: string } {
  let p = req.path || '/';
  let qs: Record<string, unknown> = (req.query || {}) as Record<string, unknown>;
  try {
    const parsed = new URL(req.originalUrl || req.url || '/', 'http://localhost');
    p = parsed.pathname || '/';
    if (!Object.keys(qs).length) {
      qs = Object.fromEntries(parsed.searchParams.entries());
    }
  } catch {
    // fallback to req.path / req.query
  }
  const clean = (p.replace(/\/+$/, '') || '/').trim();

  if (typeof qs.post === 'string' && qs.post) return { type: 'post', id: qs.post };
  if (typeof qs.u === 'string' && qs.u) return { type: 'profile', id: qs.u };
  if (typeof qs.profile === 'string' && qs.profile) return { type: 'profile', id: qs.profile };
  if (typeof qs.reel === 'string' && qs.reel) return { type: 'reel', id: qs.reel };
  if (typeof qs.story === 'string' && qs.story) return { type: 'story', id: qs.story };
  if (typeof qs.market === 'string' && qs.market) return { type: 'market', id: qs.market };
  if (typeof qs.job === 'string' && qs.job) return { type: 'job', id: qs.job };
  if (typeof qs.group === 'string' && qs.group) return { type: 'group', id: qs.group };
  if (typeof qs.page === 'string' && qs.page) return { type: 'page', id: qs.page };
  if (typeof qs.invite === 'string' && qs.invite) return { type: 'invite', id: qs.invite };

  if (clean === '/' || clean === '/home' || clean === '/signup' || clean === '/login') return { type: 'home', id: 'home' };
  if (clean === '/feed' || clean === '/home-feed' || clean === '/posts') return { type: 'feed', id: 'feed' };
  if (clean === '/reels') return { type: 'reels', id: 'reels' };
  if (clean === '/stories') return { type: 'stories', id: 'stories' };
  if (clean === '/profile' || clean === '/profiles' || clean === '/creator') return { type: 'profile', id: 'profile' };
  if (clean === '/marketplace' || clean === '/market' || clean === '/trade' || clean === '/shop') return { type: 'marketplace', id: 'marketplace' };
  if (clean === '/groups' || clean === '/communities') return { type: 'groups', id: 'groups' };
  if (clean === '/messenger' || clean === '/messages' || clean === '/chat') return { type: 'messenger', id: 'messenger' };
  if (clean === '/jobs' || clean === '/careers') return { type: 'jobs', id: 'jobs' };
  if (clean === '/ai' || clean === '/ai-command' || clean === '/meta-moon-ai') return { type: 'ai', id: 'ai' };
  if (clean === '/notifications' || clean === '/alerts') return { type: 'notifications', id: 'notifications' };
  if (clean === '/wallet' || clean === '/ejemma' || clean === '/earnings' || clean === '/exchange') return { type: 'wallet', id: 'wallet' };
  if (clean === '/live' || clean === '/video' || clean === '/studio') return { type: 'live', id: 'live' };
  if (clean === '/advertise') return { type: 'advertise', id: 'advertise' };

  if (clean.startsWith('/post/')) return { type: 'post', id: decodeURIComponent(clean.slice('/post/'.length).split('/')[0]) };
  if (clean.startsWith('/u/')) return { type: 'profile', id: decodeURIComponent(clean.slice('/u/'.length).split('/')[0]) };
  if (clean.startsWith('/@')) return { type: 'profile', id: decodeURIComponent(clean.slice('/@'.length).split('/')[0]) };
  if (clean.startsWith('/profile/')) return { type: 'profile', id: decodeURIComponent(clean.slice('/profile/'.length).split('/')[0]) };
  if (clean.startsWith('/reel/')) return { type: 'reel', id: decodeURIComponent(clean.slice('/reel/'.length).split('/')[0]) };
  if (clean.startsWith('/story/')) return { type: 'story', id: decodeURIComponent(clean.slice('/story/'.length).split('/')[0]) };
  if (clean.startsWith('/market/')) return { type: 'market', id: decodeURIComponent(clean.slice('/market/'.length).split('/')[0]) };
  if (clean.startsWith('/job/')) return { type: 'job', id: decodeURIComponent(clean.slice('/job/'.length).split('/')[0]) };
  if (clean.startsWith('/group/')) return { type: 'group', id: decodeURIComponent(clean.slice('/group/'.length).split('/')[0]) };
  if (clean.startsWith('/page/')) return { type: 'page', id: decodeURIComponent(clean.slice('/page/'.length).split('/')[0]) };
  if (clean.startsWith('/invite/')) return { type: 'invite', id: decodeURIComponent(clean.slice('/invite/'.length).split('/')[0]) };

  return { type: 'home', id: 'home' };
}

const sbPreviewCache = new Map<string, { data: SharePreviewMeta; expiresAt: number }>();

async function querySupabaseRest(pathAndQuery: string): Promise<Array<Record<string, unknown>> | null> {
  if (!SUPABASE_URL || !(SUPABASE_SERVICE_ROLE_KEY || SUPABASE_ANON_KEY)) return null;
  const key = SUPABASE_SERVICE_ROLE_KEY || SUPABASE_ANON_KEY;
  try {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/${pathAndQuery}`, {
      headers: {
        apikey: key,
        Authorization: `Bearer ${key}`,
        Accept: 'application/json',
      },
    });
    if (!res.ok) return null;
    const rows = (await res.json()) as unknown;
    return Array.isArray(rows) ? (rows as Array<Record<string, unknown>>) : null;
  } catch {
    return null;
  }
}

async function resolveSharePreviewAsync(typeRaw: string, idRaw: string): Promise<SharePreviewMeta> {
  const local = resolveSharePreview(typeRaw, idRaw);
  const type = String(typeRaw || 'home').toLowerCase();
  const id = String(idRaw || '').trim();
  if (!id || type === 'home' || type === 'invite' || (SECTION_PREVIEWS[type] && id === type)) return local;
  if (local.type !== 'home') return local;

  const cacheKey = `${type}:${id}`;
  const cached = sbPreviewCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) return cached.data;

  let resolved: SharePreviewMeta | null = null;

  if (type === 'post') {
    const rows = await querySupabaseRest(
      `posts?id=eq.${encodeURIComponent(id)}&select=id,user_id,caption,created_at,post_photos(photo_url,position)&limit=1`
    );
    const p = rows?.[0];
    if (p) {
      let cleanCap = String(p.caption || '');
      let meta: Record<string, unknown> = {};
      const mmMatch = cleanCap.match(/\u27E6MM:([A-Za-z0-9+/=_-]+)\u27E7\s*$/);
      if (mmMatch) {
        cleanCap = cleanCap.slice(0, mmMatch.index).trimEnd();
        try {
          const decoded = Buffer.from(mmMatch[1], 'base64').toString('utf8');
          meta = JSON.parse(decoded) as Record<string, unknown>;
        } catch {
          // ignore malformed metadata token
        }
      }
      const priv = String(meta.pr || 'Public').toLowerCase();
      if (priv !== 'public') {
        resolved = {
          type: 'post',
          id: String(p.id),
          title: 'Private Post · META-MOON-SW',
          description: 'Sign up or log in to META-MOON-SW to view this shared post.',
          authorName: 'META-MOON-SW',
          authorAvatar: '/pwa-192x192.png',
          badge: 'PRIVATE POST',
          stats: 'Members only',
          imageUrl: '/og-system.jpg',
          canonicalPath: `/post/${encodeURIComponent(String(p.id))}`,
          ogType: 'article',
          robots: 'noindex, nofollow',
          accent: 'gold',
        };
      } else {
        let authorName = String(meta.pgn || meta.gn || 'Moon Creator');
        let authorAvatar = String(meta.pga || '/pwa-192x192.png');
        if (!meta.pgn && p.user_id) {
          const profs = await querySupabaseRest(
            `profiles?id=eq.${encodeURIComponent(String(p.user_id))}&select=first_name,last_name,avatar_url&limit=1`
          );
          const pr = profs?.[0];
          if (pr) {
            authorName = `${pr.first_name || ''} ${pr.last_name || ''}`.trim() || authorName;
            authorAvatar = String(pr.avatar_url || authorAvatar);
          }
        }
        const cap = cleanCap.trim() || 'Shared a Moon Post on META-MOON-SW';
        const photos = Array.isArray(p.post_photos)
          ? (p.post_photos as Array<Record<string, unknown>>)
          : Array.isArray(meta.phs)
          ? (meta.phs as Array<Record<string, unknown>>)
          : [];
        const photoUrl = String(photos[0]?.photo_url || '');
        const imgUrl = isValidPublicPreviewMedia(photoUrl)
          ? photoUrl
          : isValidPublicPreviewMedia(authorAvatar)
          ? authorAvatar
          : '/og-feed.jpg';
        resolved = {
          type: 'post',
          id: String(p.id),
          title: `${authorName}: "${cap.slice(0, 68)}${cap.length > 68 ? '...' : ''}"`,
          description: `${cap.slice(0, 175)}${cap.length > 175 ? '...' : ''} — View full post & comments on META-MOON-SW.`,
          authorName,
          authorAvatar,
          badge: 'MOON POST',
          stats: 'Live post on META-MOON-SW',
          imageUrl: imgUrl,
          canonicalPath: `/post/${encodeURIComponent(String(p.id))}`,
          ogType: 'article',
          robots: 'index, follow',
          accent: 'gold',
          extra: { caption: cap, has_photo: photos.length > 0 },
        };
      }
    }
  } else if (type === 'profile') {
    const safeFilter = /^[0-9a-f-]{20,}$/i.test(id)
      ? `id=eq.${encodeURIComponent(id)}`
      : `username=ilike.${encodeURIComponent(id)}`;
    const rows = await querySupabaseRest(
      `profiles?${safeFilter}&select=id,first_name,last_name,username,avatar_url,cover_url,bio,lives_in,category&limit=1`
    );
    const pr = rows?.[0];
    if (pr) {
      const fullName = `${pr.first_name || ''} ${pr.last_name || ''}`.trim() || 'Moon Creator';
      const av = String(pr.avatar_url || '');
      const cv = String(pr.cover_url || '');
      const imgUrl = isValidPublicPreviewMedia(av) ? av : isValidPublicPreviewMedia(cv) ? cv : '/og-profile.jpg';
      resolved = {
        type: 'profile',
        id: String(pr.id),
        title: `${fullName} (@${String(pr.username || 'creator')}) on META-MOON-SW`,
        description: `${String(pr.bio || 'Creator on META-MOON-SW')} · ${String(pr.lives_in || 'Global')}.`,
        authorName: fullName,
        authorAvatar: av || '/pwa-192x192.png',
        badge: 'CREATOR PROFILE',
        stats: `${String(pr.category || 'Creator')} · META-MOON-SW`,
        imageUrl: imgUrl,
        canonicalPath: `/u/${encodeURIComponent(String(pr.id))}`,
        ogType: 'profile',
        robots: 'index, follow',
        accent: 'violet',
      };
    }
  } else if (type === 'story') {
    const rows = await querySupabaseRest(
      `moon_stories?id=eq.${encodeURIComponent(id)}&select=id,user_id,media_url,media_type,caption,expires_at&limit=1`
    );
    const st = rows?.[0];
    if (st) {
      const expired = st.expires_at ? Date.parse(String(st.expires_at)) <= Date.now() : false;
      if (expired) {
        resolved = {
          type: 'story',
          id: String(st.id),
          title: 'Story Unavailable · META-MOON-SW',
          description: 'This 24-hour Story has expired or is private.',
          authorName: 'META-MOON-SW',
          authorAvatar: '/pwa-192x192.png',
          badge: '24H STORIES',
          stats: 'Story expired',
          imageUrl: '/og-story.jpg',
          canonicalPath: `/story/${encodeURIComponent(String(st.id))}`,
          ogType: 'website',
          robots: 'noindex, nofollow',
          accent: 'gold',
        };
      } else {
        const media = st.media_type !== 'video' && isValidPublicPreviewMedia(String(st.media_url || '')) ? String(st.media_url) : '/og-story.jpg';
        resolved = {
          type: 'story',
          id: String(st.id),
          title: `Story on META-MOON-SW`,
          description: String(st.caption || 'View this live 24-hour Story on META-MOON-SW.'),
          authorName: 'META-MOON Creator',
          authorAvatar: '/pwa-192x192.png',
          badge: '24H STORY',
          stats: 'Active Story',
          imageUrl: media,
          canonicalPath: `/story/${encodeURIComponent(String(st.id))}`,
          ogType: 'article',
          robots: 'index, follow',
          accent: 'gold',
        };
      }
    }
  } else if (type === 'reel') {
    const rows = await querySupabaseRest(
      `moon_reels?id=eq.${encodeURIComponent(id)}&select=id,user_id,media_url,media_type,caption&limit=1`
    );
    const rl = rows?.[0];
    if (rl) {
      const cover = rl.media_type === 'photo' && isValidPublicPreviewMedia(String(rl.media_url || '')) ? String(rl.media_url) : '/og-reel.jpg';
      resolved = {
        type: 'reel',
        id: String(rl.id),
        title: `Reel · META-MOON-SW`,
        description: String(rl.caption || 'Watch this Reel on META-MOON-SW.'),
        authorName: 'META-MOON Creator',
        authorAvatar: '/pwa-192x192.png',
        badge: 'MOON REEL',
        stats: 'Reels Studio',
        imageUrl: cover,
        canonicalPath: `/reel/${encodeURIComponent(String(rl.id))}`,
        ogType: 'video.other',
        robots: 'index, follow',
        accent: 'cyan',
      };
    }
  } else if (type === 'market') {
    const rows = await querySupabaseRest(
      `market_products?id=eq.${encodeURIComponent(id)}&select=id,user_id,title,price,image_url,created_at&limit=1`
    );
    const item = rows?.[0];
    if (item) {
      let sellerName = 'Verified Seller';
      let sellerAvatar = '/pwa-192x192.png';
      if (item.user_id) {
        const profs = await querySupabaseRest(
          `profiles?id=eq.${encodeURIComponent(String(item.user_id))}&select=first_name,last_name,avatar_url&limit=1`
        );
        const pr = profs?.[0];
        if (pr) {
          sellerName = `${pr.first_name || ''} ${pr.last_name || ''}`.trim() || sellerName;
          sellerAvatar = String(pr.avatar_url || sellerAvatar);
        }
      }
      const price = Number(item.price || 0);
      const ngn = Math.round(price * 1600).toLocaleString('en-NG');
      resolved = {
        type: 'market',
        id: String(item.id),
        title: `${String(item.title || 'Global Trade Listing')} — ${price} EJ ($${price} USD)`,
        description: `Available on META-MOON Global Trade · Escrow-protected (~NGN ${ngn}).`,
        authorName: sellerName,
        authorAvatar: sellerAvatar,
        badge: 'GLOBAL TRADE',
        stats: `$${price} USD · NGN ${ngn} · Escrow Protected`,
        imageUrl: isValidPublicPreviewMedia(String(item.image_url || '')) ? String(item.image_url) : '/og-market.jpg',
        canonicalPath: `/market/${encodeURIComponent(String(item.id))}`,
        ogType: 'product',
        robots: 'index, follow',
        accent: 'emerald',
      };
    }
  } else if (type === 'group') {
    const rows = await querySupabaseRest(
      `groups_tbl?id=eq.${encodeURIComponent(id)}&select=id,name,description,privacy,members_count,rules&limit=1`
    );
    const g = rows?.[0];
    if (g) {
      let cover = '/og-group.jpg';
      if (typeof g.rules === 'string' && g.rules.startsWith('{"')) {
        try {
          const parsed = JSON.parse(g.rules) as Record<string, unknown>;
          if (typeof parsed.cover_url === 'string' && isValidPublicPreviewMedia(parsed.cover_url)) cover = parsed.cover_url;
        } catch {
          // ignore
        }
      }
      const isPrivate = String(g.privacy || 'Public').toLowerCase() === 'private';
      resolved = {
        type: 'group',
        id: String(g.id),
        title: `${String(g.name || 'Moon Community')} · META-MOON-SW Group`,
        description: isPrivate
          ? 'Private Group on META-MOON-SW. Request to join to view discussions and posts.'
          : String(g.description || 'Join this MoonieVerse community on META-MOON-SW.'),
        authorName: 'META-MOON Communities',
        authorAvatar: '/pwa-192x192.png',
        badge: isPrivate ? 'PRIVATE GROUP' : 'PUBLIC GROUP',
        stats: `${Number(g.members_count || 1)} members`,
        imageUrl: cover,
        canonicalPath: `/group/${encodeURIComponent(String(g.id))}`,
        ogType: 'website',
        robots: isPrivate ? 'noindex, nofollow' : 'index, follow',
        accent: 'violet',
      };
    }
  } else if (type === 'page') {
    const rows = await querySupabaseRest(
      `pages?id=eq.${encodeURIComponent(id)}&select=id,name,username,bio,category,profile_photo,cover_photo,city,followers_count&limit=1`
    );
    const pg = rows?.[0];
    if (pg) {
      const pic = isValidPublicPreviewMedia(String(pg.cover_photo || ''))
        ? String(pg.cover_photo)
        : isValidPublicPreviewMedia(String(pg.profile_photo || ''))
        ? String(pg.profile_photo)
        : '/og-profile.jpg';
      resolved = {
        type: 'profile',
        id: String(pg.id),
        title: `${String(pg.name || 'Creator Page')}${pg.username ? ' (@' + String(pg.username) + ')' : ''} · META-MOON-SW`,
        description: String(pg.bio || `${String(pg.category || 'Creator Page')} on META-MOON-SW.`),
        authorName: String(pg.name || 'Creator Page'),
        authorAvatar: String(pg.profile_photo || '/pwa-192x192.png'),
        badge: 'CREATOR PAGE',
        stats: `${Number(pg.followers_count || 0)} followers · ${String(pg.category || 'Creator')}`,
        imageUrl: pic,
        canonicalPath: `/page/${encodeURIComponent(String(pg.id))}`,
        ogType: 'profile',
        robots: 'index, follow',
        accent: 'violet',
      };
    }
  } else if (type === 'job') {
    const rows = await querySupabaseRest(
      `jobs?id=eq.${encodeURIComponent(id)}&select=id,title,company,location,salary_ej,description,status&limit=1`
    );
    const jb = rows?.[0];
    if (jb) {
      resolved = {
        type: 'job',
        id: String(jb.id),
        title: `${String(jb.title || 'Opportunity')} at ${String(jb.company || 'META-MOON Partner')}`,
        description: String(jb.description || `Location: ${String(jb.location || 'Remote')} · Apply on META-MOON-SW Jobs.`),
        authorName: String(jb.company || 'META-MOON Careers'),
        authorAvatar: '/pwa-192x192.png',
        badge: 'CAREERS',
        stats: `${Number(jb.salary_ej || 0)} EJ · ${String(jb.location || 'Remote')}`,
        imageUrl: '/og-job.jpg',
        canonicalPath: `/job/${encodeURIComponent(String(jb.id))}`,
        ogType: 'article',
        robots: 'index, follow',
        accent: 'cyan',
      };
    }
  }

  if (resolved) {
    sbPreviewCache.set(cacheKey, { data: resolved, expiresAt: Date.now() + 60000 });
    return resolved;
  }
  if (SECTION_PREVIEWS[type]) return SECTION_PREVIEWS[type];
  const fallbackSec: Record<string, string> = { post: 'feed', story: 'stories', reel: 'reels', market: 'marketplace', job: 'jobs', group: 'groups', page: 'profile', profile: 'profile' };
  if (fallbackSec[type] && SECTION_PREVIEWS[fallbackSec[type]]) return SECTION_PREVIEWS[fallbackSec[type]];
  return local;
}

async function injectDynamicHeadMetaAsync(html: string, req: Request): Promise<string> {
  const origin = getOriginFromRequest(req);
  const { type, id } = detectShareRouteFromReq(req);
  const meta = await resolveSharePreviewAsync(type, id);
  const canonicalUrl = `${origin}${meta.canonicalPath}`;
  const ogImgUrl = meta.imageUrl
    ? /^https?:\/\//i.test(meta.imageUrl)
      ? meta.imageUrl
      : `${origin}${meta.imageUrl.startsWith('/') ? meta.imageUrl : '/' + meta.imageUrl}`
    : `${origin}/api/og-image?type=${encodeURIComponent(meta.type)}&id=${encodeURIComponent(meta.id)}`;
  const ogMime = /\.jpe?g(\?|$)/i.test(ogImgUrl) ? 'image/jpeg' : 'image/png';
  const robots = meta.robots || 'index, follow';

  const jsonLd = JSON.stringify({
    '@context': 'https://schema.org',
    '@type': meta.ogType === 'article' ? 'SocialMediaPosting' : meta.ogType === 'profile' ? 'ProfilePage' : 'WebApplication',
    name: meta.title,
    url: canonicalUrl,
    description: meta.description,
    image: ogImgUrl,
    applicationCategory: 'SocialNetworkingApplication',
    operatingSystem: 'Android, iOS, Web',
    author: { '@type': 'Person', name: meta.authorName },
  }).replace(/</g, '\\u003c');

  const metaBlock = [
    `<!-- MM-DYNAMIC-OG-START -->`,
    `<link rel="canonical" href="${escHtml(canonicalUrl)}">`,
    `<title>${escHtml(meta.title)}</title>`,
    `<meta name="description" content="${escHtml(meta.description)}">`,
    `<meta name="robots" content="${escHtml(robots)}">`,
    `<meta property="og:site_name" content="META-MOON S.W">`,
    `<meta property="og:type" content="${escHtml(meta.ogType)}">`,
    `<meta property="og:url" content="${escHtml(canonicalUrl)}">`,
    `<meta property="og:title" content="${escHtml(meta.title)}">`,
    `<meta property="og:description" content="${escHtml(meta.description)}">`,
    `<meta property="og:image" content="${escHtml(ogImgUrl)}">`,
    `<meta property="og:image:secure_url" content="${escHtml(ogImgUrl)}">`,
    `<meta property="og:image:type" content="${ogMime}">`,
    `<meta property="og:image:width" content="1200">`,
    `<meta property="og:image:height" content="630">`,
    `<meta property="og:image:alt" content="${escHtml(meta.title)}">`,
    `<meta name="twitter:card" content="summary_large_image">`,
    `<meta name="twitter:title" content="${escHtml(meta.title)}">`,
    `<meta name="twitter:description" content="${escHtml(meta.description)}">`,
    `<meta name="twitter:image" content="${escHtml(ogImgUrl)}">`,
    `<meta name="twitter:image:alt" content="${escHtml(meta.title)}">`,
    `<script type="application/ld+json">${jsonLd}</script>`,
    `<!-- MM-DYNAMIC-OG-END -->`,
  ].join('\n');

  const pattern = /<!-- MM-DYNAMIC-OG-START -->[\s\S]*?<!-- MM-DYNAMIC-OG-END -->/;
  if (pattern.test(html)) {
    return html.replace(pattern, metaBlock);
  }
  return html.replace('</head>', `${metaBlock}\n</head>`);
}

// ==================== AUTH MIDDLEWARE (LOCAL + SUPABASE JWT BRIDGE) ====================

interface AuthenticatedRequest extends Request {
  authUser?: UserAccount;
  isSupabaseSession?: boolean;
}

const sbUserTokenCache = new Map<string, { user: UserAccount; expiresAt: number }>();

function isAdminUser(u?: UserAccount | null): boolean {
  return isVerifiedOwnerAccount(u);
}

function migrateLegacyAccountRecords(fromId: string, toId: string): void {
  if (!fromId || !toId || fromId === toId) return;
  for (const p of db.posts) {
    if (p.user_id === fromId) p.user_id = toId;
    for (const c of p.comments || []) {
      if (c.user_id === fromId) c.user_id = toId;
    }
    for (const c of p.photo_comments || []) {
      if (c.user_id === fromId) c.user_id = toId;
    }
    for (const r of p.reactions_list || []) {
      if (r.user_id === fromId) r.user_id = toId;
    }
    if (p.reactions_map && p.reactions_map[fromId]) {
      p.reactions_map[toId] = p.reactions_map[fromId];
      delete p.reactions_map[fromId];
    }
  }
  for (const s of db.stories) {
    if (s.user_id === fromId) s.user_id = toId;
  }
  for (const rl of db.reels) {
    if (rl.user_id === fromId) rl.user_id = toId;
    rl.likes = (rl.likes || []).map((id) => (id === fromId ? toId : id));
    for (const rc of rl.comments || []) {
      if (rc.user_id === fromId) rc.user_id = toId;
    }
  }
  db.friendships = db.friendships.map(([a, b]) => [a === fromId ? toId : a, b === fromId ? toId : b]);
  for (const fr of db.friendRequests) {
    if (fr.from_id === fromId) fr.from_id = toId;
    if (fr.to_id === fromId) fr.to_id = toId;
  }
  for (const n of db.notifications) {
    if (n.to_user_id === fromId) n.to_user_id = toId;
    if (n.actor_id === fromId) n.actor_id = toId;
  }
  for (const g of db.groups) {
    if (g.creator_id === fromId) g.creator_id = toId;
    g.member_ids = (g.member_ids || []).map((id) => (id === fromId ? toId : id));
    g.pending_ids = (g.pending_ids || []).map((id) => (id === fromId ? toId : id));
    if (g.verified_member_ids) g.verified_member_ids = g.verified_member_ids.map((id) => (id === fromId ? toId : id));
  }
  for (const pg of db.pages) {
    if (pg.owner_id === fromId) pg.owner_id = toId;
    pg.likes = pg.likes.map((id) => (id === fromId ? toId : id));
    pg.followers = pg.followers.map((id) => (id === fromId ? toId : id));
  }
  for (const m of db.marketProducts) {
    if (m.seller_id === fromId) m.seller_id = toId;
  }
  for (const j of db.jobs) {
    if (j.poster_id === fromId) j.poster_id = toId;
  }
  if (db.profiles[fromId] && !db.profiles[toId]) {
    db.profiles[toId] = { ...db.profiles[fromId], id: toId };
    delete db.profiles[fromId];
  }
}

function syncSupabaseUserToDb(sbUser: {
  id: string;
  email?: string;
  phone?: string;
  user_metadata?: Record<string, unknown>;
}): UserAccount {
  const cleanEmail = String(sbUser.email || '').trim().toLowerCase();
  const cleanPhone = String(sbUser.phone || '').trim();
  const meta = sbUser.user_metadata || {};
  const metaName = String(meta.full_name || meta.name || '').trim();
  const fullName = metaName || 'Moon Star';
  const isOwner = isOwnerEmail(cleanEmail);

  let dirty = false;
  if (cleanEmail) {
    const emailMatchUser = db.users.find((u) => u.id !== sbUser.id && u.email.trim().toLowerCase() === cleanEmail);
    if (emailMatchUser) {
      migrateLegacyAccountRecords(emailMatchUser.id, sbUser.id);
      emailMatchUser.id = sbUser.id;
      dirty = true;
    } else if (cleanEmail === OWNER_EMAILS[0] && db.profiles['user_chigozie'] && sbUser.id !== 'user_chigozie') {
      migrateLegacyAccountRecords('user_chigozie', sbUser.id);
      dirty = true;
    }
  }

  let existing = db.users.find((u) => u.id === sbUser.id);
  if (!existing) {
    existing = {
      id: sbUser.id,
      email: cleanEmail,
      phone: cleanPhone,
      passwordHash: 'supabase_managed',
      fullName,
      role: isOwner ? 'admin' : 'member',
      accountStatus: 'active',
      createdAt: new Date().toISOString(),
    };
    db.users.push(existing);
    dirty = true;
  } else {
    const strictRole = enforceStrictRoleForUser(existing);
    if (existing.role !== strictRole) {
      existing.role = strictRole;
      dirty = true;
    }
    if (cleanEmail && !existing.email) {
      existing.email = cleanEmail;
      dirty = true;
    }
    if (metaName && isPlaceholderProfileName(existing.fullName, '', cleanEmail)) {
      existing.fullName = metaName;
      dirty = true;
    }
  }

  if (!db.profiles[sbUser.id]) {
    const parts = fullName.split(/\s+/).filter(Boolean);
    const bMonth = Number(meta.birth_month || 0);
    const bDay = Number(meta.birth_day || 0);
    const bYear = Number(meta.birth_year || 0);
    db.profiles[sbUser.id] = {
      id: sbUser.id,
      first_name: parts[0] || 'Moon',
      last_name: parts.slice(1).join(' ') || (parts[0] ? '' : 'Star'),
      username: ((parts.join('') || 'moonstar').toLowerCase().replace(/[^a-z0-9]/g, '') || 'moonstar').slice(0, 20) + sbUser.id.slice(-3),
      email: cleanEmail,
      phone: cleanPhone,
      avatar_url: String(meta.avatar_url || meta.picture || '/pwa-192x192.png'),
      cover_url: '/og-system.jpg',
      bio: 'Digital creator • META-MOON S.W',
      category: 'Digital creator',
      lives_in: 'United States of Biafra',
      country: 'United States of Biafra',
      state: 'Omambala',
      hometown: '—',
      relationship: 'Single',
      ej_balance: 25,
      invite_link: `/u/${sbUser.id}`,
      birth_month: bMonth || undefined,
      birth_day: bDay || undefined,
      birth_year: bYear || undefined,
      birthday_verified: false,
      created_at: new Date().toISOString(),
    };
    dirty = true;
  }

  if (dirty) saveDatabase();
  return existing;
}

async function resolveTokenString(token: string): Promise<{ user: UserAccount; isSupabase: boolean } | null> {
  if (!token) return null;
  const payload = verifyToken(token);
  if (payload && typeof payload.sub === 'string') {
    const localUser = db.users.find((u) => u.id === payload.sub) || null;
    if (!localUser) return null;
    localUser.role = enforceStrictRoleForUser(localUser);
    return { user: localUser, isSupabase: false };
  }

  if (token.split('.').length === 3 && SUPABASE_URL && SUPABASE_ANON_KEY) {
    const cacheKey = crypto.createHash('sha256').update(token).digest('hex');
    const cached = sbUserTokenCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return { user: cached.user, isSupabase: true };
    }
    try {
      const sbRes = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
        headers: {
          apikey: SUPABASE_ANON_KEY,
          Authorization: `Bearer ${token}`,
        },
      });
      if (sbRes.ok) {
        const sbUser = (await sbRes.json()) as {
          id?: string;
          email?: string;
          phone?: string;
          user_metadata?: Record<string, unknown>;
        };
        if (sbUser?.id) {
          const synced = syncSupabaseUserToDb({
            id: sbUser.id,
            email: sbUser.email,
            phone: sbUser.phone,
            user_metadata: sbUser.user_metadata,
          });
          sbUserTokenCache.set(cacheKey, { user: synced, expiresAt: Date.now() + 30000 });
          return { user: synced, isSupabase: true };
        }
      }
    } catch {
      // ignore Supabase fetch errors and return null -> 401
    }
  }
  return null;
}

async function resolveAuthUser(req: Request): Promise<{ user: UserAccount; isSupabase: boolean } | null> {
  const hdr = String(req.headers.authorization || '');
  const token = hdr.startsWith('Bearer ') ? hdr.slice(7).trim() : '';
  const tokenResolved = await resolveTokenString(token);
  if (tokenResolved) return tokenResolved;

  const qEmail = String(req.query?.owner_email || req.query?.email || '').trim().toLowerCase();
  const hEmail = String(req.headers['x-owner-email'] || '').trim().toLowerCase();
  const xEmail = hEmail || qEmail;

  if (xEmail && isOwnerEmail(xEmail)) {
    let ownerAcc = db.users.find((u) => (u.email || '').trim().toLowerCase() === xEmail);
    if (!ownerAcc) {
      ownerAcc = {
        id: `owner-${xEmail}`,
        email: xEmail,
        phone: '',
        passwordHash: '',
        fullName: 'META-MOON Owner',
        role: 'admin',
        createdAt: new Date().toISOString(),
      } as UserAccount;
      db.users.push(ownerAcc);
      try {
        saveDatabase();
      } catch (e) {
        console.error('saveDatabase error:', e);
      }
    }
    return { user: ownerAcc!, isSupabase: false };
  }

  return null;
}

async function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  const resolved = await resolveAuthUser(req);
  if (!resolved) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (resolved.user.accountStatus === 'banned') {
    res.status(403).json({ error: 'Account permanently banned by META-MOON S.W Owners.' });
    return;
  }
  if (resolved.user.accountStatus === 'suspended') {
    res.status(403).json({ error: 'Account temporarily suspended pending owner review.' });
    return;
  }
  req.authUser = resolved.user;
  req.isSupabaseSession = resolved.isSupabase;
  next();
}

const requireOwner = createOwnerGuard(resolveAuthUser);

function getProfile(uid: string): ProfileRecord {
  if (db.profiles[uid]) return db.profiles[uid];
  const u = db.users.find((x) => x.id === uid);
  const parts = String(u?.fullName || 'Moon Star').trim().split(/\s+/);
  const fresh: ProfileRecord = {
    id: uid,
    first_name: parts[0] || 'Moon',
    last_name: parts.slice(1).join(' ') || 'Star',
    username: ((parts.join('') || 'moonstar').toLowerCase().replace(/[^a-z0-9]/g, '') || 'moonstar').slice(0, 24),
    email: u?.email || '',
    phone: u?.phone || '',
    avatar_url: '/pwa-192x192.png',
    cover_url: '/og-metamoon.jpg',
    bio: 'Digital creator • META-MOON S.W',
    category: 'Digital creator',
    lives_in: 'United States of Biafra',
    country: 'United States of Biafra',
    state: 'Omambala',
    hometown: '—',
    relationship: 'Single',
    ej_balance: 25,
    invite_link: `/invite/MOON-STAR-2026`,
    created_at: new Date().toISOString(),
  };
  db.profiles[uid] = fresh;
  saveDatabase();
  return fresh;
}

function isDefaultAvatarUrl(url?: string): boolean {
  const s = String(url || '').trim();
  return !s || s === '/pwa-192x192.png' || s === '/apple-touch-icon.png' || s === '/og-metamoon.png' || s === '/og-metamoon.jpg' || s === '/og-system.jpg' || s.startsWith('data:image/svg+xml');
}

function isPlaceholderProfileName(first?: string, last?: string, email?: string): boolean {
  const f = String(first || '').trim();
  const l = String(last || '').trim();
  const full = `${f} ${l}`.trim().toLowerCase();
  const emailPrefix = String(email || '').split('@')[0].trim().toLowerCase();
  if (!full || full === 'moon star' || full === 'moon') return true;
  if (emailPrefix && (full === `${emailPrefix} star` || full === emailPrefix)) return true;
  return false;
}

function propagateAuthorProfile(uid: string): void {
  const prof = db.profiles[uid];
  if (!prof) return;
  const name = `${prof.first_name || ''} ${prof.last_name || ''}`.trim() || 'Moon Star';
  const av = prof.avatar_url || '/pwa-192x192.png';
  for (const p of db.posts) {
    if (p.user_id === uid && !p.page_id) {
      p.user_name = name;
      if (!isDefaultAvatarUrl(av) || isDefaultAvatarUrl(p.author_avatar)) p.author_avatar = av;
    }
    for (const c of p.comments || []) {
      if (c.user_id === uid) {
        c.user_name = name;
        if (!isDefaultAvatarUrl(av) || isDefaultAvatarUrl(c.author_avatar)) c.author_avatar = av;
      }
    }
    for (const c of p.photo_comments || []) {
      if (c.user_id === uid) {
        c.user_name = name;
        if (!isDefaultAvatarUrl(av) || isDefaultAvatarUrl(c.author_avatar)) c.author_avatar = av;
      }
    }
    for (const r of p.reactions_list || []) {
      if (r.user_id === uid) r.user_name = name;
    }
  }
  for (const s of db.stories) {
    if (s.user_id === uid) {
      s.user_name = name;
      if (!isDefaultAvatarUrl(av) || isDefaultAvatarUrl(s.author_avatar)) s.author_avatar = av;
    }
  }
  for (const rl of db.reels) {
    if (rl.user_id === uid && !rl.page_id) {
      rl.user_name = name;
      if (!isDefaultAvatarUrl(av) || isDefaultAvatarUrl(rl.author_avatar)) rl.author_avatar = av;
    }
  }
  for (const n of db.notifications) {
    if (n.actor_id === uid) {
      n.actor_name = name;
      if (!isDefaultAvatarUrl(av) || isDefaultAvatarUrl(n.actor_avatar)) n.actor_avatar = av;
    }
  }
}

function upsertImportedProfile(raw: Record<string, unknown>, preferIncoming = false): boolean {
  const id = String(raw?.id || '').trim();
  if (!id) return false;
  let existing = db.profiles[id];
  const rawEmail = String(raw.email || existing?.email || '').trim().toLowerCase();
  const inFirst = String(raw.first_name || '').trim();
  const inLast = String(raw.last_name || '').trim();
  const inAvatar = String(raw.avatar_url || '').trim();
  const inCover = String(raw.cover_url || '').trim();
  let dirty = false;

  if (!existing) {
    existing = {
      id,
      first_name: inFirst || 'Moon',
      last_name: inLast || (inFirst ? '' : 'Star'),
      username: String(raw.username || id).slice(0, 32),
      email: rawEmail,
      phone: String(raw.phone || ''),
      avatar_url: inAvatar || '/pwa-192x192.png',
      cover_url: inCover || '/og-metamoon.jpg',
      bio: String(raw.bio || 'Digital creator • META-MOON S.W'),
      category: String(raw.category || 'Digital creator'),
      lives_in: String(raw.lives_in || 'United States of Biafra'),
      country: String(raw.country || 'United States of Biafra'),
      state: String(raw.state || ''),
      hometown: String(raw.hometown || '—'),
      relationship: String(raw.relationship || 'Single'),
      work: typeof raw.work === 'string' ? raw.work : undefined,
      education: typeof raw.education === 'string' ? raw.education : undefined,
      ej_balance: Number(raw.ej_balance || 25),
      invite_link: `/u/${id}`,
      created_at: String(raw.created_at || new Date().toISOString()),
    };
    db.profiles[id] = existing;
    propagateAuthorProfile(id);
    return true;
  }

  const curIsPlaceholder = isPlaceholderProfileName(existing.first_name, existing.last_name, existing.email || rawEmail);
  const inIsPlaceholder = isPlaceholderProfileName(inFirst, inLast, rawEmail);
  if ((inFirst || inLast) && (!inIsPlaceholder || curIsPlaceholder)) {
    if (preferIncoming || curIsPlaceholder) {
      if (inFirst && existing.first_name !== inFirst) {
        existing.first_name = inFirst;
        dirty = true;
      }
      if (raw.last_name !== undefined && existing.last_name !== inLast) {
        existing.last_name = inLast;
        dirty = true;
      }
    }
  }
  if (inAvatar && (!isDefaultAvatarUrl(inAvatar) || isDefaultAvatarUrl(existing.avatar_url))) {
    if ((preferIncoming || isDefaultAvatarUrl(existing.avatar_url)) && existing.avatar_url !== inAvatar) {
      existing.avatar_url = inAvatar;
      dirty = true;
    }
  }
  if (inCover && (!isDefaultAvatarUrl(inCover) || isDefaultAvatarUrl(existing.cover_url))) {
    if ((preferIncoming || isDefaultAvatarUrl(existing.cover_url)) && existing.cover_url !== inCover) {
      existing.cover_url = inCover;
      dirty = true;
    }
  }
  const optionalTextFields: Array<keyof ProfileRecord> = [
    'username', 'bio', 'category', 'lives_in', 'country', 'state', 'hometown', 'relationship', 'work', 'education', 'email', 'phone',
  ];
  for (const field of optionalTextFields) {
    const val = raw[field];
    if (typeof val === 'string' && val.trim() && (preferIncoming || !existing[field])) {
      const cleanVal = val.trim();
      if ((existing as unknown as Record<string, unknown>)[field] !== cleanVal) {
        (existing as unknown as Record<string, unknown>)[field] = cleanVal;
        dirty = true;
      }
    }
  }
  if (dirty) propagateAuthorProfile(id);
  return dirty;
}

function enrichPost(p: PostRecord): PostRecord {
  const prof = db.profiles[p.user_id];
  const pg = p.page_id ? db.pages.find((x) => x.id === p.page_id) : null;
  const authorName = pg
    ? pg.name
    : prof
    ? `${prof.first_name || ''} ${prof.last_name || ''}`.trim() || p.user_name || 'Moon Star'
    : p.user_name || 'Moon Star';
  const authorAvatar = pg
    ? pg.avatar_url
    : prof && (!isDefaultAvatarUrl(prof.avatar_url) || isDefaultAvatarUrl(p.author_avatar))
    ? prof.avatar_url
    : p.author_avatar || '/pwa-192x192.png';
  return {
    ...p,
    user_name: authorName,
    author_avatar: authorAvatar,
    comments: (p.comments || []).map((c) => {
      const cp = db.profiles[c.user_id];
      return {
        ...c,
        user_name: cp ? `${cp.first_name || ''} ${cp.last_name || ''}`.trim() || c.user_name || 'Moon Star' : c.user_name || 'Moon Star',
        author_avatar: cp && (!isDefaultAvatarUrl(cp.avatar_url) || isDefaultAvatarUrl(c.author_avatar)) ? cp.avatar_url : c.author_avatar || '/pwa-192x192.png',
      };
    }),
    reactions_list: (p.reactions_list || []).map((r) => {
      const rp = db.profiles[r.user_id];
      return {
        ...r,
        user_name: rp ? `${rp.first_name || ''} ${rp.last_name || ''}`.trim() || r.user_name || 'Moon Star' : r.user_name || 'Moon Star',
      };
    }),
  };
}

function displayName(uid: string): string {
  const p = getProfile(uid);
  return `${p.first_name || ''} ${p.last_name || ''}`.trim() || 'Moon Star';
}

function areFriends(a: string, b: string): boolean {
  return db.friendships.some(([x, y]) => (x === a && y === b) || (x === b && y === a));
}

function createNotification(n: Omit<NotificationRecord, 'id' | 'is_read' | 'created_at'>): void {
  if (!n.to_user_id || n.to_user_id === n.actor_id) return;
  db.notifications.unshift({
    ...n,
    id: `notif-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    is_read: false,
    created_at: new Date().toISOString(),
  });
  if (db.notifications.length > 200) db.notifications.length = 200;
}

function buildFriendsPayload(uid: string) {
  const friendIds = new Set<string>();
  for (const [a, b] of db.friendships) {
    if (a === uid) friendIds.add(b);
    else if (b === uid) friendIds.add(a);
  }
  const friends = Array.from(friendIds).map((id) => getProfile(id));
  const incomingRequests = db.friendRequests
    .filter((r) => r.to_id === uid && r.status === 'pending')
    .map((r) => ({ ...r, from_profile: getProfile(r.from_id) }));
  const outgoingRequests = db.friendRequests
    .filter((r) => r.from_id === uid && r.status === 'pending')
    .map((r) => ({ ...r, to_profile: getProfile(r.to_id) }));
  const dismissed = new Set(db.dismissedSuggestions[uid] || []);
  const pendingInIds = new Set(incomingRequests.map((r) => r.from_id));
  const suggestions = Object.values(db.profiles)
    .filter((p) => p.id !== uid && !friendIds.has(p.id) && !pendingInIds.has(p.id) && !dismissed.has(p.id))
    .slice(0, 25)
    .map((p) => ({ ...p, reason: p.lives_in ? `From ${p.lives_in}` : 'People you may know' }));
  return { friends, incomingRequests, outgoingRequests, suggestions };
}

function buildBirthdaysToday(uid: string) {
  const now = new Date();
  const curMonth = now.getMonth() + 1;
  const curDay = now.getDate();
  const friendIds = new Set<string>();
  for (const [a, b] of db.friendships) {
    if (a === uid) friendIds.add(b);
    else if (b === uid) friendIds.add(a);
  }
  friendIds.add(uid);

  const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const celebrants: Array<Record<string, unknown>> = [];
  const upcomingFriends: Array<Record<string, unknown>> = [];

  for (const pid of friendIds) {
    const p = getProfile(pid);
    if (!p.birth_month || !p.birth_day) continue;
    const name = `${p.first_name} ${p.last_name}`.trim();
    if (Number(p.birth_month) === curMonth && Number(p.birth_day) === curDay) {
      celebrants.push({
        id: p.id,
        name,
        avatar_url: p.avatar_url,
        is_self: p.id === uid,
        verified: Boolean(p.birthday_verified),
      });
    } else {
      const target = new Date(now.getFullYear(), Number(p.birth_month) - 1, Number(p.birth_day));
      if (target.getTime() < now.getTime()) target.setFullYear(now.getFullYear() + 1);
      const daysUntil = Math.max(1, Math.ceil((target.getTime() - now.getTime()) / 86400000));
      if (daysUntil <= 45) {
        upcomingFriends.push({
          id: p.id,
          name,
          avatar_url: p.avatar_url,
          date_label: `${monthNames[Number(p.birth_month) - 1]} ${p.birth_day}`,
          days_until: daysUntil,
        });
      }
    }
  }
  upcomingFriends.sort((a, b) => Number(a.days_until) - Number(b.days_until));
  return { celebrants, upcomingFriends, upcomingBirthdays: upcomingFriends };
}

function enrichReel(r: ReelRecord, uid?: string) {
  return {
    ...r,
    likes_count: (r.likes || []).length,
    comments_count: (r.comments || []).length,
    liked_by_me: uid ? (r.likes || []).includes(uid) : false,
  };
}

// ==================== EXPRESS APP & ROUTES ====================

async function startServer() {
  const app = express();
  const httpServer = http.createServer(app);
  app.set('trust proxy', true);
  app.use((req: Request, res: Response, next: NextFunction) => {
    const origin = String(req.headers.origin || '').trim();
    const allowedOrigin =
      !origin ||
      origin === 'https://localhost' ||
      origin === 'http://localhost' ||
      origin === 'capacitor://localhost' ||
      origin === 'ionic://localhost' ||
      origin === 'https://metamoonsw.pages.dev' ||
      origin.endsWith('.metamoonsw.pages.dev') ||
      origin.endsWith('.run.app') ||
      origin.startsWith('http://localhost:') ||
      origin.startsWith('http://127.0.0.1:');
    if (origin && allowedOrigin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Owner-Email, X-Media-Mime, X-Requested-With');
      res.setHeader('Access-Control-Expose-Headers', 'Content-Length, Content-Disposition, Content-Type');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });
  app.use(express.json({ limit: '16mb' }));

  // Attach real-time WebSocket Messenger & 3-Owner Command Hub
  const msgRateTracker = new Map<string, number[]>();
  const realtimeHub: RealtimeHub = attachMessengerRealtimeServer(
    httpServer,
    resolveTokenString,
    (client, payload, hub) => {
      const ev = String(payload?.event || '');
      const cid = String(payload?.conversationId || '');
      if (!cid) return;
      const conv = db.conversations.find((c) => c.id === cid && c.participants.includes(client.userId));
      if (!conv) return;
      if (ev === 'typing:start' || ev === 'typing:stop') {
        hub.pushToUsers(conv.participants, ev, {
          conversationId: cid,
          userId: client.userId,
          userName: displayName(client.userId),
        }, client.userId);
      } else if (ev === 'moonie:emote') {
        hub.pushToUsers(conv.participants, 'moonie:emote', {
          conversationId: cid,
          userId: client.userId,
          userName: displayName(client.userId),
          emote: String(payload?.emote || '✨'),
        });
      } else if (ev === 'call:signal') {
        hub.pushToUsers(conv.participants, 'call:signal', {
          conversationId: cid,
          fromUserId: client.userId,
          fromName: displayName(client.userId),
          mode: String(payload?.mode || 'video'),
          roomId: String(payload?.roomId || ''),
          kind: String(payload?.kind || 'ring'),
        }, client.userId);
      }
    }
  );

  // Register META-MOON AI Security & 3-Owner Command Centre
  const securityAi = registerSecurityAiRoutes(app, {
    db,
    saveDatabase,
    requireOwner,
    getProfile,
    displayName,
    createNotification,
    pushToOwners: (event, data) => realtimeHub.pushToOwners(event, data),
    getRealtimeStats: () => realtimeHub.getStats(),
  });

  // Register Ads Manager & Unified Payments (Paystack / Flutterwave / Stripe / EJemma Wallet)
  registerAdsAndPaymentRoutes(app, {
    db,
    saveDatabase,
    requireAuth,
    requireOwner,
    getProfile,
    displayName,
    createNotification,
    getServerFxRates,
    onAuditLog: securityAi.recordAuditLog,
    onSecurityCheck: securityAi.analyzeSecurityEvent,
    pushToOwners: (event, data) => realtimeHub.pushToOwners(event, data),
  });

  // STRICT SERVER-SIDE SOURCE / HTML / ZIP GUARD (runs before any static or Vite middleware)
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (isProtectedSourceRequestPath(req.path)) {
      return void requireOwner(req, res, () => {
        res.status(403).json({ error: 'Direct file exposure disabled. Use authorized Owner Export endpoints.' });
      });
    }
    next();
  });

  // Public Mobile / Desktop Install Metadata & Android APK Download Endpoint
  app.get('/api/app/install-info', (_req: Request, res: Response) => {
    const apkPath = path.resolve(__dirname, 'releases', 'META-MOON-SW.apk');
    const apkAvailable = fs.existsSync(apkPath);
    res.json({
      ok: true,
      appName: 'META-MOON S.W',
      pwaInstallSupported: true,
      androidApkAvailable: apkAvailable,
      androidApkUrl: '/api/download-android-apk',
      capacitorAndroidReady: fs.existsSync(path.resolve(__dirname, 'android')),
      capacitorIosReady: fs.existsSync(path.resolve(__dirname, 'ios')),
      platforms: ['Android', 'iPhone', 'iPad', 'Android Tablet', 'Windows', 'Mac', 'Linux'],
    });
  });

  app.get('/api/download-android-apk', (_req: Request, res: Response) => {
    const apkPath = path.resolve(__dirname, 'releases', 'META-MOON-SW.apk');
    if (fs.existsSync(apkPath)) {
      res.setHeader('Content-Type', 'application/vnd.android.package-archive');
      res.setHeader('Content-Disposition', 'attachment; filename="META-MOON-SW.apk"');
      res.setHeader('Cache-Control', 'no-store');
      res.sendFile(apkPath);
      return;
    }
    res.status(501).json({
      error: 'Signed Android APK binary is not yet compiled on this Linux container (no Java JDK / Android SDK installed).',
      capacitorProjectReady: fs.existsSync(path.resolve(__dirname, 'android')),
      buildInstructions: 'Build using included Capacitor project: npm run build && npx cap sync android && cd android && ./gradlew assembleRelease, then upload APK to /releases/META-MOON-SW.apk.',
    });
  });

  // --- DYNAMIC OG IMAGE ENDPOINT (ALWAYS 1200x630 PNG) ---
  app.get('/api/og-image', async (req: Request, res: Response) => {
    const type = String(req.query.type || 'home');
    const id = String(req.query.id || 'home');
    const meta = await resolveSharePreviewAsync(type, id);
    const png = renderOgCardPng({
      badge: String(req.query.badge || meta.badge),
      title: String(req.query.title || meta.title),
      subtitle: String(req.query.author || `${meta.authorName}${meta.stats ? ' · ' + meta.stats : ''}`),
      snippet: String(req.query.subtitle || meta.description),
      footer: `META-MOON S.W  |  ${meta.stats || 'Tap to preview & open'}`,
      accent: meta.accent,
    });
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.send(png);
  });

  // Serve approved static OG preview artwork directly from public/
  app.get('/og-metamoon.jpg', async (_req: Request, res: Response) => {
    const staticFile = path.resolve(__dirname, 'public', 'og-metamoon.jpg');
    if (fs.existsSync(staticFile)) {
      res.setHeader('Cache-Control', 'public, max-age=300');
      res.sendFile(staticFile);
      return;
    }
    const meta = await resolveSharePreviewAsync('home', 'home');
    const png = renderOgCardPng({
      badge: meta.badge,
      title: meta.title,
      subtitle: meta.authorName,
      snippet: meta.description,
      footer: 'META-MOON-SW  |  Sign Up & Join the META-MOONIEVERSE Social World',
      accent: 'gold',
    });
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.send(png);
  });

  // --- PUBLIC PREVIEW ENDPOINTS (UNAUTHENTICATED CRAWLERS & LANDING CARD) ---
  app.get('/api/public/preview', async (req: Request, res: Response) => {
    const type = String(req.query.type || 'home');
    const id = String(req.query.id || 'home');
    const meta = await resolveSharePreviewAsync(type, id);
    const origin = getOriginFromRequest(req);
    const ogImg = meta.imageUrl
      ? /^https?:\/\//i.test(meta.imageUrl)
        ? meta.imageUrl
        : `${origin}${meta.imageUrl.startsWith('/') ? meta.imageUrl : '/' + meta.imageUrl}`
      : `${origin}/api/og-image?type=${encodeURIComponent(meta.type)}&id=${encodeURIComponent(meta.id)}`;
    const previewData = {
      ...meta,
      avatar_url: meta.authorAvatar || '',
      share_url: `${origin}${meta.canonicalPath}`,
      og_image_url: ogImg,
    };
    res.json({
      ok: true,
      ...previewData,
      preview: previewData,
    });
  });

  app.get('/api/public/profile/:id', async (req: Request, res: Response) => {
    let prof = db.profiles[req.params.id] || Object.values(db.profiles).find((p) => p.username === req.params.id);
    if (!prof) {
      const safeFilter = /^[0-9a-f-]{20,}$/i.test(req.params.id)
        ? `id=eq.${encodeURIComponent(req.params.id)}`
        : `username=eq.${encodeURIComponent(req.params.id)}`;
      const rows = await querySupabaseRest(
        `profiles?${safeFilter}&select=id,first_name,last_name,username,bio,category,lives_in,avatar_url&limit=1`
      );
      const r = rows?.[0];
      if (r) {
        res.json({ ok: true, profile: r });
        return;
      }
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    res.json({
      ok: true,
      profile: {
        id: prof.id,
        first_name: prof.first_name,
        last_name: prof.last_name,
        username: prof.username,
        bio: prof.bio,
        category: prof.category,
        lives_in: prof.lives_in,
        avatar_url: prof.avatar_url,
      },
    });
  });

  app.get('/api/public/avatar/:id', (req: Request, res: Response) => {
    const prof = db.profiles[req.params.id];
    const url = prof?.avatar_url || '/pwa-192x192.png';
    if (url.startsWith('data:image/')) {
      const m = /^data:(image\/[a-z0-9.+-]+);base64,(.+)$/i.exec(url);
      if (m) {
        res.setHeader('Content-Type', m[1]);
        res.send(Buffer.from(m[2], 'base64'));
        return;
      }
    }
    res.redirect(url.startsWith('/') || /^https?:\/\//i.test(url) ? url : '/pwa-192x192.png');
  });

  // --- SUPABASE OAUTH POPUP CALLBACK HANDLER ---
  app.get('/auth/callback', (_req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Completing Sign-In · META-MOON S.W</title></head>
<body style="margin:0;background:#070815;color:#fff;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;text-align:center;padding:24px">
<div><div style="font-size:32px;margin-bottom:8px">🌙</div><b>Completing secure sign-in…</b><p id="msg" style="color:#b8c2e0;font-size:13px">Returning to META-MOON S.W.</p></div>
<script>
(function(){
  var q = new URLSearchParams(window.location.search);
  var hash = window.location.hash || '';
  var err = q.get('error_description') || q.get('error') || '';
  if (!err && hash.indexOf('error_description=') >= 0) {
    err = new URLSearchParams(hash.replace(/^#/,'')).get('error_description') || 'OAuth sign-in cancelled.';
  }
  var payload = {
    type: 'METAMOON_OAUTH_RESULT',
    code: q.get('code') || '',
    hash: hash,
    error: err || ''
  };
  if (window.opener && !window.opener.closed) {
    try {
      window.opener.postMessage(payload, window.location.origin);
      setTimeout(function(){ window.close(); }, 120);
      return;
    } catch (_) {}
  }
  window.location.replace('/' + (hash || (payload.code ? '?code=' + encodeURIComponent(payload.code) : '')));
})();
</script></body></html>`);
  });

  // --- AUTHENTICATION, SUPABASE OAUTH & INVITE CODES ---
  app.get('/api/auth/oauth/status', (_req: Request, res: Response) => {
    res.json({
      google: SUPABASE_OAUTH_PROVIDERS.has('google'),
      facebook: SUPABASE_OAUTH_PROVIDERS.has('facebook'),
      tiktok: SUPABASE_OAUTH_PROVIDERS.has('tiktok'),
    });
  });

  app.get('/api/auth/oauth/:provider/url', (req: Request, res: Response) => {
    const p = String(req.params.provider || 'OAuth').trim().toLowerCase();
    if (p === 'google' || p === 'facebook') {
      if (SUPABASE_OAUTH_PROVIDERS.has(p)) {
        res.json({
          mode: 'supabase_oauth',
          provider: p,
        });
        return;
      }
    }
    res.json({
      mode: 'coming_soon',
      provider: p,
      message: `${p.charAt(0).toUpperCase() + p.slice(1)} OAuth requires provider setup in your Supabase Auth settings. Use Continue with Email (Invite Code: MOON-STAR-2026) anytime.`,
    });
  });

  app.post('/api/auth/invite/validate', (req: Request, res: Response) => {
    const cleanEmail = String(req.body?.email || '').trim().toLowerCase();
    const cleanInvite = String(req.body?.inviteCode || '').trim().toUpperCase();
    if (cleanEmail && isOwnerEmail(cleanEmail)) {
      res.json({ ok: true, admin: true, owner: true });
      return;
    }
    const inv = db.invites.find((i) => i.code.toUpperCase() === cleanInvite && !i.revoked);
    if (!inv) {
      res.status(403).json({ error: 'Invalid or revoked invite code. Ask an admin for an active invite code (e.g. MOON-STAR-2026).' });
      return;
    }
    if (inv.uses >= inv.maxUses) {
      res.status(403).json({ error: 'This invite code has reached its maximum number of uses.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/auth/register/send-otp', async (req: Request, res: Response) => {
    const {
      fullName = '',
      channel = 'email',
      target = '',
      password = '',
      inviteCode = '',
      birthMonth = 0,
      birthDay = 0,
      birthYear = 0,
      birthCertificateUrl = '',
    } = req.body || {};

    const cleanName = String(fullName).trim();
    const cleanTarget = String(target).trim().toLowerCase();
    const cleanInvite = String(inviteCode).trim().toUpperCase();
    const cleanPass = String(password);

    if (!cleanName) {
      res.status(400).json({ error: 'Full name is required.' });
      return;
    }
    if (!cleanTarget) {
      res.status(400).json({ error: 'Valid email or phone is required.' });
      return;
    }
    if (cleanPass.length < 8 || !/[A-Za-z]/.test(cleanPass) || !/[0-9]/.test(cleanPass)) {
      res.status(400).json({ error: 'Password must be 8+ characters with letters and at least 1 number.' });
      return;
    }

    const exists = db.users.some(
      (u) => u.email.toLowerCase() === cleanTarget || (u.phone && u.phone.toLowerCase() === cleanTarget)
    );
    if (exists) {
      res.status(409).json({ error: 'An account with this email or phone already exists. Switch to Login.' });
      return;
    }

    const isAdminEmail = channel === 'email' && isOwnerEmail(cleanTarget);
    if (!isAdminEmail) {
      const inv = db.invites.find((i) => i.code.toUpperCase() === cleanInvite && !i.revoked);
      if (!inv) {
        res.status(403).json({ error: 'Invalid or revoked invite code. Ask an admin for an active invite code (e.g. MOON-STAR-2026).' });
        return;
      }
      if (inv.uses >= inv.maxUses) {
        res.status(403).json({ error: 'This invite code has reached its maximum number of uses.' });
        return;
      }
    }

    const otp = String(crypto.randomInt(100000, 999999));
    let deliveredByEmail = false;
    const resendKey = String(process.env.RESEND_API_KEY || '').trim();
    if (channel === 'email' && resendKey) {
      try {
        const mailRes = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${resendKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            from: process.env.RESEND_FROM_EMAIL || 'META-MOON S.W <onboarding@resend.dev>',
            to: [cleanTarget],
            subject: 'Your META-MOON S.W Verification Code',
            html: `<p>Welcome to <b>META-MOON S.W</b>, ${escHtml(cleanName)}.</p><p>Your 6-digit verification code is: <b style="font-size:20px;letter-spacing:3px">${otp}</b></p><p>This code expires in 10 minutes.</p>`,
          }),
        });
        deliveredByEmail = mailRes.ok;
      } catch {
        deliveredByEmail = false;
      }
    }

    if (!deliveredByEmail && process.env.ALLOW_TEST_OTP !== 'true') {
      res.status(503).json({
        error: channel === 'phone'
          ? 'Phone SMS OTP requires an SMS provider configured in Supabase Auth (Twilio/MessageBird). Please use Email registration.'
          : 'Email OTP delivery service (RESEND_API_KEY) is not configured for fallback mode. Register with Email via Supabase Auth.',
      });
      return;
    }

    otpStore.set(cleanTarget, {
      target: cleanTarget,
      channel: channel === 'phone' ? 'phone' : 'email',
      otp,
      fullName: cleanName,
      passwordHash: hashPassword(cleanPass),
      inviteCode: cleanInvite,
      birthMonth: Number(birthMonth) || 0,
      birthDay: Number(birthDay) || 0,
      birthYear: Number(birthYear) || 0,
      birthCertificateUrl: String(birthCertificateUrl || ''),
      expiresAt: Date.now() + 10 * 60 * 1000,
    });

    res.json({
      ok: true,
      ...(process.env.ALLOW_TEST_OTP === 'true' && !deliveredByEmail ? { testOtpCode: otp } : {}),
      message: deliveredByEmail
        ? 'Verification code sent to your email. Enter the 6-digit code below.'
        : 'OTP generated. Enter the 6-digit code to finish registration.',
    });
  });

  app.post('/api/auth/register/verify-otp', (req: Request, res: Response) => {
    const cleanTarget = String(req.body?.target || '').trim().toLowerCase();
    const cleanOtp = String(req.body?.otp || '').trim();
    const pending = otpStore.get(cleanTarget);
    if (!pending) {
      res.status(400).json({ error: 'No pending verification found. Request a new OTP.' });
      return;
    }
    if (Date.now() > pending.expiresAt) {
      otpStore.delete(cleanTarget);
      res.status(400).json({ error: 'OTP expired. Request a new OTP.' });
      return;
    }
    if (pending.otp !== cleanOtp) {
      res.status(400).json({ error: 'Incorrect OTP code.' });
      return;
    }

    if (pending.inviteCode) {
      const inv = db.invites.find((i) => i.code.toUpperCase() === pending.inviteCode && !i.revoked);
      if (inv && inv.uses < inv.maxUses) inv.uses += 1;
    }

    const uid = `user_${crypto.randomUUID().slice(0, 12)}`;
    const isAdmin = pending.channel === 'email' && isOwnerEmail(cleanTarget);
    const newUser: UserAccount = {
      id: uid,
      email: pending.channel === 'email' ? cleanTarget : '',
      phone: pending.channel === 'phone' ? cleanTarget : '',
      passwordHash: pending.passwordHash,
      fullName: pending.fullName,
      role: isAdmin ? 'admin' : 'member',
      createdAt: new Date().toISOString(),
    };
    db.users.push(newUser);

    const parts = pending.fullName.split(/\s+/).filter(Boolean);
    const hasBdayCert = Boolean(pending.birthMonth && pending.birthCertificateUrl);
    db.profiles[uid] = {
      id: uid,
      first_name: parts[0] || 'Moon',
      last_name: parts.slice(1).join(' ') || 'Star',
      username: ((parts.join('') || 'moonstar').toLowerCase().replace(/[^a-z0-9]/g, '') || 'moonstar').slice(0, 20) + uid.slice(-3),
      email: newUser.email,
      phone: newUser.phone,
      avatar_url: '/pwa-192x192.png',
      cover_url: '/og-metamoon.jpg',
      bio: 'Digital creator • META-MOON S.W',
      category: 'Digital creator',
      lives_in: 'United States of Biafra',
      country: 'United States of Biafra',
      state: 'Omambala',
      hometown: '—',
      relationship: 'Single',
      ej_balance: 25,
      invite_link: `/u/${uid}`,
      birth_month: pending.birthMonth || undefined,
      birth_day: pending.birthDay || undefined,
      birth_year: pending.birthYear || undefined,
      birth_certificate_url: pending.birthCertificateUrl || undefined,
      birthday_verified: hasBdayCert,
      created_at: newUser.createdAt,
    };

    if (hasBdayCert && pending.birthMonth) {
      const bg = db.groups.find((g) => g.is_birthday_group && g.birth_month === pending.birthMonth);
      if (bg) {
        if (!bg.member_ids.includes(uid)) bg.member_ids.push(uid);
        bg.verified_member_ids = bg.verified_member_ids || [];
        if (!bg.verified_member_ids.includes(uid)) bg.verified_member_ids.push(uid);
      }
    }

    otpStore.delete(cleanTarget);
    saveDatabase();

    const token = signToken({ sub: uid, role: newUser.role, exp: Date.now() + 7 * 86400000 });
    res.json({
      ok: true,
      token,
      user: {
        id: newUser.id,
        email: newUser.email,
        phone: newUser.phone,
        isLocalSession: true,
        user_metadata: { full_name: newUser.fullName },
      },
    });
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const rawId = String(req.body?.identifier || req.body?.email || req.body?.phone || '').trim().toLowerCase();
    const pass = String(req.body?.password || '');
    if (!rawId || !pass) {
      res.status(400).json({ error: 'Email/phone and password required.' });
      return;
    }

    if (securityAi.isThrottled(req.ip || rawId)) {
      res.status(429).json({ error: 'Too many failed login attempts detected. Temporary 15-minute protection active.' });
      return;
    }

    const user = db.users.find(
      (u) => u.email.toLowerCase() === rawId || (u.phone && u.phone.toLowerCase() === rawId)
    );
    if (!user || user.passwordHash === 'supabase_managed' || !String(user.passwordHash || '').includes(':')) {
      res.status(404).json({
        notFoundLocally: true,
        supabaseManaged: Boolean(user),
        error: 'Continue with Supabase authentication.',
      });
      return;
    }

    if (user.accountStatus === 'banned') {
      res.status(403).json({ error: 'Account permanently banned by META-MOON S.W Owners.' });
      return;
    }
    if (user.accountStatus === 'suspended') {
      res.status(403).json({ error: 'Account temporarily suspended pending owner review.' });
      return;
    }

    if (!verifyPassword(pass, user.passwordHash)) {
      securityAi.analyzeSecurityEvent({
        userId: user.id,
        ip: req.ip,
        eventType: 'login_failed',
        targetId: rawId,
      });
      res.status(401).json({ error: 'Wrong password.', canTrySupabase: true });
      return;
    }

    user.role = enforceStrictRoleForUser(user);
    const token = signToken({ sub: user.id, role: user.role, exp: Date.now() + 7 * 86400000 });
    res.json({
      ok: true,
      token,
      isAdmin: isVerifiedOwnerAccount(user),
      isOwner: isVerifiedOwnerAccount(user),
      user: {
        id: user.id,
        email: user.email,
        phone: user.phone,
        isLocalSession: true,
        isAdmin: isVerifiedOwnerAccount(user),
        isOwner: isVerifiedOwnerAccount(user),
        user_metadata: { full_name: user.fullName },
      },
    });
  });

  app.post('/api/auth/login-record', (_req: Request, res: Response) => {
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const u = req.authUser!;
    res.json({
      ok: true,
      isAdmin: isAdminUser(u),
      isOwner: isVerifiedOwnerAccount(u),
      user: {
        id: u.id,
        email: u.email,
        phone: u.phone,
        isLocalSession: !req.isSupabaseSession,
        isAdmin: isAdminUser(u),
        isOwner: isVerifiedOwnerAccount(u),
        user_metadata: { full_name: u.fullName },
      },
    });
  });

  app.get('/api/auth/admin/invites', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Admin access required.' });
      return;
    }
    res.json({
      ok: true,
      invites: db.invites.map((i) => ({
        id: i.id,
        preview: i.code,
        label: i.label,
        uses: i.uses,
        maxUses: i.maxUses,
        revoked: i.revoked,
      })),
    });
  });

  app.post('/api/auth/admin/invites', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Admin access required.' });
      return;
    }
    const label = String(req.body?.label || 'Private Member').trim().slice(0, 60);
    const maxUses = Math.max(1, Math.min(500, Number(req.body?.maxUses) || 1));
    const code = `MOON-${crypto.randomBytes(2).toString('hex').toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
    const inv: InviteRecord = {
      id: `inv-${Date.now()}`,
      code,
      label,
      maxUses,
      uses: 0,
      revoked: false,
      createdBy: req.authUser!.id,
      createdAt: new Date().toISOString(),
    };
    db.invites.unshift(inv);
    saveDatabase();
    res.json({ ok: true, code, invite: inv });
  });

  app.delete('/api/auth/admin/invites/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Admin access required.' });
      return;
    }
    const inv = db.invites.find((i) => i.id === req.params.id);
    if (inv) {
      inv.revoked = true;
      saveDatabase();
    }
    res.json({ ok: true });
  });

  // --- ADMIN MODERATION, VERIFICATION & DISPUTE QUEUES ---
  app.get('/api/admin/overview', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Admin access required.' });
      return;
    }
    const pendingBirthdays = Object.values(db.profiles)
      .filter((p) => p.birthday_verification_status === 'pending' && p.birth_certificate_url)
      .map((p) => ({
        user_id: p.id,
        name: `${p.first_name} ${p.last_name}`.trim(),
        birth_month: p.birth_month,
        birth_day: p.birth_day,
        birth_year: p.birth_year,
        certificate_url: p.birth_certificate_url,
        submitted_at: p.birthday_cert_submitted_at || p.created_at,
      }));
    const flaggedJobs = db.jobs
      .filter((j) => j.status !== 'removed' && (j.reports || []).length > 0)
      .map((j) => ({
        id: j.id,
        title: j.title,
        company: j.company,
        reports_count: j.reports.length,
        latest_reason: j.reports[j.reports.length - 1]?.reason || '',
      }));
    const pendingWithdrawals = db.withdrawals
      .filter((w) => w.status === 'pending')
      .map((w) => ({
        ...w,
        user_name: displayName(w.user_id),
      }));
    const disputedOrders = db.marketOrders
      .filter((o) => o.escrow_status === 'disputed')
      .map((o) => ({
        ...o,
        buyer_name: displayName(o.buyer_id),
      }));
    res.json({
      ok: true,
      pendingBirthdays,
      flaggedJobs,
      pendingWithdrawals,
      disputedOrders,
    });
  });

  app.post('/api/admin/birthday/:userId/decision', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Admin access required.' });
      return;
    }
    const prof = db.profiles[req.params.userId];
    if (!prof) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const approve = String(req.body?.decision || '') === 'approve';
    prof.birthday_verified = approve;
    prof.birthday_verification_status = approve ? 'approved' : 'rejected';
    if (prof.birth_month) {
      const bg = db.groups.find((g) => g.is_birthday_group && Number(g.birth_month) === Number(prof.birth_month));
      if (bg) {
        bg.verified_member_ids = bg.verified_member_ids || [];
        if (approve) {
          if (!bg.member_ids.includes(prof.id)) bg.member_ids.push(prof.id);
          if (!bg.verified_member_ids.includes(prof.id)) bg.verified_member_ids.push(prof.id);
        } else {
          bg.verified_member_ids = bg.verified_member_ids.filter((id) => id !== prof.id);
        }
      }
    }
    createNotification({
      to_user_id: prof.id,
      actor_id: req.authUser!.id,
      actor_name: 'META-MOON Admin',
      actor_avatar: '/pwa-192x192.png',
      type: 'birthday_review',
      title: approve ? 'Birthday Verification Approved 🎂' : 'Birthday Verification Declined',
      content: approve
        ? 'Your birth certificate was verified and your Birthday Month Group badge is now active.'
        : 'Your submitted certificate could not be verified. Please upload a clearer matching document.',
    });
    saveDatabase();
    res.json({ ok: true, profile: prof });
  });

  app.post('/api/admin/jobs/:id/moderate', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Admin access required.' });
      return;
    }
    const job = db.jobs.find((j) => j.id === req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job not found.' });
      return;
    }
    const action = String(req.body?.action || 'dismiss');
    if (action === 'remove') {
      job.status = 'removed';
    } else {
      job.reports = [];
      job.status = 'active';
    }
    saveDatabase();
    res.json({ ok: true, status: job.status });
  });

  app.post('/api/admin/payouts/:id/status', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Admin access required.' });
      return;
    }
    const wd = db.withdrawals.find((w) => w.id === req.params.id);
    if (!wd) {
      res.status(404).json({ error: 'Withdrawal not found.' });
      return;
    }
    if (wd.status !== 'pending') {
      res.status(400).json({ error: `Withdrawal already ${wd.status}.` });
      return;
    }
    const nextStatus = String(req.body?.status || 'completed') === 'rejected' ? 'rejected' : 'completed';
    wd.status = nextStatus;
    if (nextStatus === 'rejected') {
      const prof = getProfile(wd.user_id);
      prof.ej_balance = Number(((prof.ej_balance || 0) + Number(wd.amount_ejemma || 0)).toFixed(2));
      db.walletTransactions.unshift({
        id: `tx-${Date.now()}`,
        user_id: wd.user_id,
        title: `Withdrawal Refunded (${wd.id})`,
        amount_ejemma: Number(wd.amount_ejemma || 0),
        payout_currency: wd.payout_currency,
        status: 'refunded',
        created_at: new Date().toISOString(),
      });
    }
    saveDatabase();
    res.json({ ok: true, withdrawal: wd });
  });

  app.post('/api/admin/orders/:id/resolve', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Admin access required.' });
      return;
    }
    const order = db.marketOrders.find((o) => o.id === req.params.id);
    if (!order) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }
    if (order.escrow_status === 'released' || order.escrow_status === 'refunded') {
      res.status(400).json({ error: `Order already ${order.escrow_status}.` });
      return;
    }
    const resolution = String(req.body?.resolution || 'refund');
    if (resolution === 'release') {
      order.escrow_status = 'released';
      order.updated_at = new Date().toISOString();
      const payouts = new Map<string, number>();
      for (const it of order.items) {
        const sid = it.seller_id || db.marketProducts.find((p) => p.id === it.product_id)?.seller_id;
        if (sid) payouts.set(sid, (payouts.get(sid) || 0) + Number(it.unit_price || 0) * Number(it.qty || 1));
      }
      for (const [sid, amt] of payouts.entries()) {
        const sp = getProfile(sid);
        sp.ej_balance = Number(((sp.ej_balance || 0) + amt).toFixed(2));
        db.walletTransactions.unshift({
          id: `tx-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
          user_id: sid,
          title: `Admin Released Escrow (${order.id})`,
          amount_ejemma: Number(amt.toFixed(2)),
          payout_currency: order.payout_preference,
          status: 'completed',
          created_at: new Date().toISOString(),
        });
      }
    } else {
      order.escrow_status = 'refunded';
      order.updated_at = new Date().toISOString();
      const bp = getProfile(order.buyer_id);
      bp.ej_balance = Number(((bp.ej_balance || 0) + order.total_ejemma).toFixed(2));
      db.walletTransactions.unshift({
        id: `tx-${Date.now()}`,
        user_id: order.buyer_id,
        title: `Escrow Refund (${order.id})`,
        amount_ejemma: order.total_ejemma,
        payout_currency: order.payout_preference,
        status: 'refunded',
        created_at: new Date().toISOString(),
      });
    }
    saveDatabase();
    res.json({ ok: true, order });
  });

  app.post('/api/admin/wallet/credit', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (!isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Admin access required.' });
      return;
    }
    const targetUid = String(req.body?.userId || req.authUser!.id).trim();
    const amount = Number(req.body?.amount || 0);
    if (!Number.isFinite(amount) || amount <= 0 || amount > 5000) {
      res.status(400).json({ error: 'Credit amount must be between 1 and 5000 EJemma.' });
      return;
    }
    const prof = getProfile(targetUid);
    prof.ej_balance = Number(((prof.ej_balance || 0) + amount).toFixed(2));
    db.walletTransactions.unshift({
      id: `tx-${Date.now()}`,
      user_id: targetUid,
      title: String(req.body?.note || 'Admin Verified EJemma Credit').slice(0, 80),
      amount_ejemma: amount,
      payout_currency: 'USD',
      status: 'completed',
      created_at: new Date().toISOString(),
    });
    saveDatabase();
    res.json({ ok: true, balance: prof.ej_balance });
  });

  // --- MEDIA UPLOADS & CONFINED SERVING ---
  app.post('/api/social/media/raw', express.raw({ type: 'application/octet-stream', limit: '25mb' }), requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const buf = req.body as Buffer;
    if (!Buffer.isBuffer(buf) || !buf.length) {
      res.status(400).json({ error: 'Empty media body.' });
      return;
    }
    const rawMime = String(req.headers['x-media-mime'] || 'image/jpeg').split(';')[0].trim().toLowerCase();
    const extMap: Record<string, string> = {
      'image/jpeg': 'jpg',
      'image/jpg': 'jpg',
      'image/png': 'png',
      'image/webp': 'webp',
      'image/gif': 'gif',
      'video/webm': 'webm',
      'video/mp4': 'mp4',
      'video/quicktime': 'mov',
      'audio/mpeg': 'mp3',
      'audio/mp3': 'mp3',
      'audio/webm': 'weba',
      'audio/ogg': 'ogg',
      'application/pdf': 'pdf',
    };
    const ext = extMap[rawMime] || 'bin';
    const fn = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}.${ext}`;
    const targetPath = path.resolve(MEDIA_DIR, fn);
    if (!targetPath.startsWith(MEDIA_DIR + path.sep)) {
      res.status(400).json({ error: 'Invalid filename.' });
      return;
    }
    fs.writeFileSync(targetPath, buf);
    res.json({ ok: true, url: `/api/social/media/${fn}` });
  });

  app.post('/api/social/media', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const dataUrl = String(req.body?.dataUrl || '');
    const m = /^data:([a-z0-9.+/-]+);base64,(.+)$/i.exec(dataUrl);
    if (!m) {
      res.status(400).json({ error: 'Valid base64 dataUrl required.' });
      return;
    }
    const mime = m[1].toLowerCase();
    const ext = mime.split('/')[1]?.replace(/[^a-z0-9]/g, '') || 'bin';
    const buf = Buffer.from(m[2], 'base64');
    const fn = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}.${ext}`;
    const targetPath = path.resolve(MEDIA_DIR, fn);
    if (!targetPath.startsWith(MEDIA_DIR + path.sep)) {
      res.status(400).json({ error: 'Invalid path.' });
      return;
    }
    fs.writeFileSync(targetPath, buf);
    res.json({ ok: true, url: `/api/social/media/${fn}` });
  });

  app.get('/api/social/media/:filename', (req: Request, res: Response) => {
    const safeName = path.basename(String(req.params.filename || ''));
    if (!safeName || safeName.startsWith('.')) {
      res.status(400).json({ error: 'Invalid media name.' });
      return;
    }
    const targetPath = path.resolve(MEDIA_DIR, safeName);
    if (!targetPath.startsWith(MEDIA_DIR + path.sep) || !fs.existsSync(targetPath)) {
      res.status(404).json({ error: 'Media not found.' });
      return;
    }
    res.sendFile(targetPath);
  });

  // --- BOOTSTRAP & PROFILES ---
  app.post('/api/social/bootstrap', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    let myProf = getProfile(uid);
    const incoming = req.body?.profile;
    const fromSupabase = Boolean(req.body?.fromSupabase || req.isSupabaseSession);
    if (incoming && typeof incoming === 'object') {
      const changed = upsertImportedProfile({ ...incoming, id: uid }, fromSupabase);
      myProf = getProfile(uid);
      if (changed) saveDatabase();
    }

    const frData = buildFriendsPayload(uid);
    const ownedPages = db.pages.filter((p) => p.owner_id === uid);
    const activePage = myProf.active_page_id ? db.pages.find((p) => p.id === myProf.active_page_id && p.owner_id === uid) : null;
    const activeIdentity = activePage
      ? { mode: 'page', page_id: activePage.id, name: activePage.name, avatar_url: activePage.avatar_url }
      : { mode: 'user', name: `${myProf.first_name} ${myProf.last_name}`.trim(), avatar_url: myProf.avatar_url };

    const myNotifs = db.notifications.filter((n) => n.to_user_id === uid);
    res.json({
      ok: true,
      profile: myProf,
      posts: db.posts.map(enrichPost),
      reels: db.reels.map((r) => enrichReel(r, uid)),
      friends: frData.friends,
      incomingRequests: frData.incomingRequests,
      outgoingRequests: frData.outgoingRequests,
      suggestions: frData.suggestions,
      notifications: myNotifs,
      unreadNotificationCount: myNotifs.filter((n) => !n.is_read).length,
      ownedPages,
      activeIdentity,
      birthdaysToday: buildBirthdaysToday(uid),
    });
  });

  app.post('/api/social/profiles/sync', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const list = Array.isArray(req.body?.profiles) ? req.body.profiles : [];
    let dirty = false;
    for (const p of list) {
      if (p && typeof p === 'object' && upsertImportedProfile(p as Record<string, unknown>, true)) {
        dirty = true;
      }
    }
    if (dirty) saveDatabase();
    res.json({ ok: true, suggestions: buildFriendsPayload(uid).suggestions });
  });

  const handleProfilePatch = (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const b = req.body || {};
    const fields: Array<keyof ProfileRecord> = [
      'first_name', 'last_name', 'bio', 'lives_in', 'country', 'state', 'hometown',
      'relationship', 'family', 'pronouns', 'languages', 'links', 'work',
      'education', 'hobbies', 'travel', 'contact_info', 'category', 'avatar_url', 'cover_url',
    ];
    const criticalNonEmpty = new Set<keyof ProfileRecord>(['first_name', 'last_name', 'avatar_url', 'cover_url']);
    for (const f of fields) {
      if (typeof b[f] === 'string') {
        const val = String(b[f]);
        if (criticalNonEmpty.has(f) && !val.trim() && String((prof as unknown as Record<string, unknown>)[f] || '').trim()) {
          continue;
        }
        (prof as unknown as Record<string, unknown>)[f] = val;
      }
    }
    if (b.birth_month !== undefined) {
      const nextMonth = Number(b.birth_month) || 0;
      if (nextMonth && prof.birth_month && nextMonth !== Number(prof.birth_month)) {
        for (const g of db.groups) {
          if (g.is_birthday_group && g.birth_month === prof.birth_month) {
            g.member_ids = g.member_ids.filter((id) => id !== uid);
            g.verified_member_ids = (g.verified_member_ids || []).filter((id) => id !== uid);
          }
        }
        prof.birthday_verified = false;
      }
      if (nextMonth) prof.birth_month = nextMonth;
    }
    if (b.birth_day !== undefined && Number(b.birth_day)) prof.birth_day = Number(b.birth_day);
    if (b.birth_year !== undefined && Number(b.birth_year)) prof.birth_year = Number(b.birth_year);
    propagateAuthorProfile(uid);
    saveDatabase();
    res.json({ ok: true, profile: prof });
  };
  app.patch('/api/social/profile/me', requireAuth, handleProfilePatch);
  app.patch('/api/social/profile', requireAuth, handleProfilePatch);

  app.get('/api/social/profile/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const meId = req.authUser!.id;
    const targetId = req.params.id;
    const prof = db.profiles[targetId] || Object.values(db.profiles).find((p) => p.username === targetId);
    if (!prof) {
      res.status(404).json({ error: 'Profile not found.' });
      return;
    }
    const targetPosts = db.posts.filter((p) => p.user_id === prof.id && !p.page_id).map(enrichPost);
    const friendRel = prof.id === meId
      ? 'self'
      : areFriends(meId, prof.id)
      ? 'friends'
      : db.friendRequests.some((r) => r.from_id === meId && r.to_id === prof.id && r.status === 'pending')
      ? 'outgoing'
      : db.friendRequests.some((r) => r.from_id === prof.id && r.to_id === meId && r.status === 'pending')
      ? 'incoming'
      : 'none';
    const incomingReq = db.friendRequests.find((r) => r.from_id === prof.id && r.to_id === meId && r.status === 'pending');
    const outgoingReq = db.friendRequests.find((r) => r.from_id === meId && r.to_id === prof.id && r.status === 'pending');
    const relationship = friendRel === 'outgoing' ? 'pending_out' : friendRel === 'incoming' ? 'pending_in' : friendRel;
    res.json({
      ok: true,
      profile: prof,
      posts: targetPosts,
      relation: friendRel,
      relationship,
      requestId: incomingReq?.id || outgoingReq?.id || null,
      friendsCount: db.friendships.filter(([a, b]) => a === prof.id || b === prof.id).length,
    });
  });

  app.post('/api/social/profile/professional', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const prof = getProfile(req.authUser!.id);
    prof.professional_mode = req.body?.enabled !== undefined ? Boolean(req.body.enabled) : !prof.professional_mode;
    if (typeof req.body?.professional_category === 'string' && req.body.professional_category.trim()) {
      prof.category = req.body.professional_category.trim();
    }
    saveDatabase();
    res.json({ ok: true, profile: prof });
  });

  app.post('/api/social/switch-identity', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const pageId = String(req.body?.pageId || '').trim();
    if (!pageId) {
      prof.active_page_id = '';
      saveDatabase();
      res.json({ ok: true, active_page_id: '', activeIdentity: { mode: 'user', name: displayName(uid), avatar_url: prof.avatar_url } });
      return;
    }
    const pg = db.pages.find((p) => p.id === pageId && p.owner_id === uid);
    if (!pg) {
      res.status(403).json({ error: 'You do not own this Page.' });
      return;
    }
    prof.active_page_id = pg.id;
    saveDatabase();
    res.json({ ok: true, active_page_id: pg.id, activeIdentity: { mode: 'page', page_id: pg.id, pageId: pg.id, name: pg.name, avatar_url: pg.avatar_url } });
  });

  // --- POSTS, REACTIONS, COMMENTS, VIEWS, SHARES ---
  app.get('/api/social/posts', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    res.json({ ok: true, posts: db.posts.map(enrichPost) });
  });

  app.post('/api/social/posts', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const isPersonalMediaPost = req.body?.post_kind === 'profile_photo' || req.body?.post_kind === 'cover_photo';
    const activePage = !isPersonalMediaPost && prof.active_page_id ? db.pages.find((p) => p.id === prof.active_page_id && p.owner_id === uid) : null;
    const caption = String(req.body?.caption || '').slice(0, 4000);
    const postPhotos = Array.isArray(req.body?.post_photos) ? req.body.post_photos.slice(0, 4) : [];
    const bgStyle = String(req.body?.bg_style || '');
    const privacy = String(req.body?.privacy || 'Public');
    if (!caption.trim() && !postPhotos.length) {
      res.status(400).json({ error: 'Write something or attach at least one photo.' });
      return;
    }
    const post: PostRecord = {
      id: db.nextPostId++,
      user_id: uid,
      user_name: activePage ? activePage.name : displayName(uid),
      author_avatar: activePage ? activePage.avatar_url : prof.avatar_url,
      page_id: activePage?.id,
      page_name: activePage?.name,
      caption,
      bg_style: postPhotos.length ? '' : bgStyle,
      privacy,
      post_photos: postPhotos,
      reactions_map: {},
      reactions_list: [],
      comments: [],
      photo_comments: [],
      photo_reactions: [],
      views_count: 1,
      shares_count: 0,
      created_at: new Date().toISOString(),
    };
    db.posts.unshift(post);
    saveDatabase();
    res.json({ ok: true, post: enrichPost(post) });
  });

  app.patch('/api/social/posts/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const post = db.posts.find((p) => String(p.id) === String(req.params.id));
    if (!post) {
      res.status(404).json({ error: 'Post not found.' });
      return;
    }
    if (post.user_id !== uid && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Permission denied.' });
      return;
    }
    if (typeof req.body?.caption === 'string') post.caption = req.body.caption.slice(0, 4000);
    if (typeof req.body?.privacy === 'string') post.privacy = req.body.privacy;
    saveDatabase();
    res.json({ ok: true, post: enrichPost(post) });
  });

  app.delete('/api/social/posts/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const idx = db.posts.findIndex((p) => String(p.id) === String(req.params.id));
    if (idx < 0) {
      res.status(404).json({ error: 'Post not found.' });
      return;
    }
    if (db.posts[idx].user_id !== uid && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Permission denied.' });
      return;
    }
    db.posts.splice(idx, 1);
    saveDatabase();
    res.json({ ok: true });
  });

  app.post('/api/social/posts/:id/repost', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const orig = db.posts.find((p) => String(p.id) === String(req.params.id));
    if (!orig) {
      res.status(404).json({ error: 'Original post not found.' });
      return;
    }
    const prof = getProfile(uid);
    orig.shares_count = (orig.shares_count || 0) + 1;
    const extraCap = String(req.body?.caption || '').trim();
    const origSnippet = orig.caption ? `\n\n🔁 Reposted from ${orig.user_name}:\n"${orig.caption}"` : `\n\n🔁 Reposted from ${orig.user_name}`;
    const post: PostRecord = {
      id: db.nextPostId++,
      user_id: uid,
      user_name: displayName(uid),
      author_avatar: prof.avatar_url,
      caption: (extraCap + origSnippet).trim().slice(0, 4000),
      bg_style: '',
      privacy: String(req.body?.privacy || 'Public'),
      post_photos: (orig.post_photos || []).slice(0, 4),
      reactions_map: {},
      reactions_list: [],
      comments: [],
      photo_comments: [],
      photo_reactions: [],
      views_count: 1,
      shares_count: 0,
      created_at: new Date().toISOString(),
    };
    db.posts.unshift(post);
    createNotification({
      to_user_id: orig.user_id,
      actor_id: uid,
      actor_name: displayName(uid),
      actor_avatar: prof.avatar_url,
      type: 'share',
      title: `${displayName(uid)} reposted your post`,
      content: (orig.caption || 'Shared post').slice(0, 90),
      post_id: orig.id,
    });
    saveDatabase();
    res.json({ ok: true, post: enrichPost(post) });
  });

  app.post('/api/social/posts/import', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const profs = Array.isArray(req.body?.profiles) ? req.body.profiles : [];
    const incomingPosts = Array.isArray(req.body?.posts) ? req.body.posts : [];
    let dirty = false;
    for (const pr of profs) {
      if (pr && typeof pr === 'object' && upsertImportedProfile(pr as Record<string, unknown>, true)) {
        dirty = true;
      }
    }
    for (const sp of incomingPosts) {
      if (!sp || !sp.id || !sp.user_id) continue;
      const pid: number | string = typeof sp.id === 'number' || /^\d+$/.test(String(sp.id)) ? Number(sp.id) : String(sp.id);
      if (typeof pid === 'number' && pid >= db.nextPostId) db.nextPostId = pid + 1;
      const photos: PostPhoto[] = Array.isArray(sp.post_photos)
        ? sp.post_photos
            .filter((ph: any) => ph && ph.photo_url)
            .map((ph: any, idx: number) => ({ photo_url: String(ph.photo_url), position: Number(ph.position ?? idx) }))
        : [];
      const rListRaw = Array.isArray(sp.reactions) ? sp.reactions : Array.isArray(sp.reactions_list) ? sp.reactions_list : [];
      const rMap: Record<string, string> = {};
      const rList: Array<{ user_id: string; user_name: string; reaction: string }> = [];
      for (const r of rListRaw) {
        if (!r?.user_id) continue;
        const rUid = String(r.user_id);
        const rType = String(r.reaction || 'moon_like');
        rMap[rUid] = rType;
        const rp = db.profiles[rUid];
        rList.push({
          user_id: rUid,
          user_name: rp ? `${rp.first_name || ''} ${rp.last_name || ''}`.trim() || String(r.user_name || 'Moon Star') : String(r.user_name || 'Moon Star'),
          reaction: rType,
        });
      }
      const cListRaw = Array.isArray(sp.comments) ? sp.comments : [];
      const mappedComments: CommentRecord[] = cListRaw
        .filter((c: any) => c && c.text)
        .map((c: any, idx: number) => {
          const cuid = String(c.user_id || sp.user_id);
          const cp = db.profiles[cuid];
          return {
            id: c.id ?? `sb-c-${pid}-${idx}`,
            post_id: pid,
            user_id: cuid,
            user_name: cp ? `${cp.first_name || ''} ${cp.last_name || ''}`.trim() || String(c.user_name || 'Moon Star') : String(c.user_name || 'Moon Star'),
            author_avatar: cp?.avatar_url || String(c.author_avatar || '/pwa-192x192.png'),
            text: String(c.text || ''),
            parent_id: c.parent_id ?? null,
            photo_index: c.photo_index ?? null,
            reactions: c.reactions && typeof c.reactions === 'object' ? c.reactions : {},
            created_at: String(c.created_at || sp.created_at || new Date().toISOString()),
          };
        });
      const existing = db.posts.find((p) => String(p.id) === String(pid));
      const authorProf = getProfile(String(sp.user_id));
      const authorName = `${authorProf.first_name || ''} ${authorProf.last_name || ''}`.trim() || 'Moon Star';
      if (!existing) {
        db.posts.push({
          id: pid,
          user_id: String(sp.user_id),
          user_name: authorName,
          author_avatar: authorProf.avatar_url || '/pwa-192x192.png',
          caption: String(sp.caption || ''),
          bg_style: String(sp.bg_style || ''),
          privacy: String(sp.privacy || 'Public'),
          post_photos: photos,
          reactions_map: rMap,
          reactions_list: rList,
          comments: mappedComments,
          photo_comments: Array.isArray(sp.photo_comments) ? sp.photo_comments : [],
          photo_reactions: Array.isArray(sp.photo_reactions) ? sp.photo_reactions : [],
          views_count: Number(sp.views_count || Math.max(1, rList.length + mappedComments.length)),
          shares_count: Number(sp.shares_count || 0),
          created_at: String(sp.created_at || new Date().toISOString()),
        });
        dirty = true;
      } else {
        if (!existing.post_photos.length && photos.length) {
          existing.post_photos = photos;
          dirty = true;
        }
        for (const r of rList) {
          if (!existing.reactions_map[r.user_id]) {
            existing.reactions_map[r.user_id] = r.reaction;
            existing.reactions_list.push(r);
            dirty = true;
          }
        }
        for (const c of mappedComments) {
          if (!existing.comments.some((ec) => String(ec.id) === String(c.id))) {
            existing.comments.push(c);
            dirty = true;
          }
        }
      }
    }
    if (dirty) {
      db.posts.sort((a, b) => Date.parse(b.created_at || '') - Date.parse(a.created_at || ''));
      saveDatabase();
    }
    res.json({ ok: true, posts: db.posts.map(enrichPost) });
  });

  app.post('/api/social/posts/:id/react', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const pid = String(req.params.id);
    const post = db.posts.find((p) => String(p.id) === pid);
    if (!post) {
      res.status(404).json({ error: 'Post not found.' });
      return;
    }
    const reaction = String(req.body?.reaction || 'moon_like');
    const photoIndex = req.body?.photoIndex;
    const toggle = req.body?.toggle !== false;
    const name = displayName(uid);

    if (photoIndex !== null && photoIndex !== undefined) {
      const idx = Number(photoIndex);
      post.photo_reactions = post.photo_reactions || [];
      const existingIdx = post.photo_reactions.findIndex((r) => r.user_id === uid && Number(r.photo_index) === idx);
      let activeReaction: string | null = reaction;
      if (existingIdx >= 0 && toggle && post.photo_reactions[existingIdx].reaction === reaction) {
        post.photo_reactions.splice(existingIdx, 1);
        activeReaction = null;
      } else if (existingIdx >= 0) {
        post.photo_reactions[existingIdx].reaction = reaction;
      } else {
        post.photo_reactions.push({ user_id: uid, user_name: name, reaction, photo_index: idx });
      }
      saveDatabase();
      res.json({ ok: true, post: enrichPost(post), activeReaction });
      return;
    }

    const cur = post.reactions_map[uid];
    let activeReaction: string | null = reaction;
    if (cur === reaction && toggle) {
      delete post.reactions_map[uid];
      post.reactions_list = post.reactions_list.filter((r) => r.user_id !== uid);
      activeReaction = null;
    } else {
      post.reactions_map[uid] = reaction;
      post.reactions_list = [...post.reactions_list.filter((r) => r.user_id !== uid), { user_id: uid, user_name: name, reaction }];
      createNotification({
        to_user_id: post.user_id,
        actor_id: uid,
        actor_name: name,
        actor_avatar: getProfile(uid).avatar_url,
        type: 'reaction',
        title: `${name} reacted to your post`,
        content: (post.caption || '').slice(0, 90) || 'Reacted to your Moon Post',
        reaction,
        post_id: post.id,
      });
    }
    saveDatabase();
    res.json({ ok: true, post: enrichPost(post), activeReaction });
  });

  app.get('/api/social/posts/:id/reactors', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const pid = String(req.params.id);
    const post = db.posts.find((p) => String(p.id) === pid);
    if (!post) {
      res.status(404).json({ error: 'Post not found.' });
      return;
    }
    const photoIdx = req.query.photoIndex;
    const rawList =
      photoIdx !== undefined && photoIdx !== ''
        ? (post.photo_reactions || []).filter((r) => Number(r.photo_index) === Number(photoIdx))
        : post.reactions_list || [];
    const reactors = rawList.map((r) => {
      const p = getProfile(r.user_id);
      return { ...r, user_name: displayName(r.user_id), avatar_url: p.avatar_url, bio: p.bio };
    });
    res.json({ ok: true, reactors });
  });

  app.post('/api/social/posts/:id/comments', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const pid = String(req.params.id);
    const post = db.posts.find((p) => String(p.id) === pid);
    if (!post) {
      res.status(404).json({ error: 'Post not found.' });
      return;
    }
    const text = String(req.body?.text || '').trim().slice(0, 2000);
    if (!text) {
      res.status(400).json({ error: 'Comment text required.' });
      return;
    }
    const prof = getProfile(uid);
    const name = displayName(uid);
    const photoIdx = req.body?.photoIndex ?? req.body?.photo_index ?? null;
    const parentId = req.body?.parentId ?? req.body?.parent_id ?? null;
    const comment: CommentRecord = {
      id: db.nextCommentId++,
      post_id: post.id,
      user_id: uid,
      user_name: name,
      author_avatar: prof.avatar_url,
      text,
      parent_id: parentId ?? null,
      photo_index: photoIdx !== null && photoIdx !== undefined ? Number(photoIdx) : null,
      reactions: {},
      created_at: new Date().toISOString(),
    };
    if (comment.photo_index !== null) {
      post.photo_comments = post.photo_comments || [];
      post.photo_comments.push(comment);
    } else {
      post.comments = post.comments || [];
      post.comments.push(comment);
    }
    createNotification({
      to_user_id: post.user_id,
      actor_id: uid,
      actor_name: name,
      actor_avatar: prof.avatar_url,
      type: parentId ? 'reply' : 'comment',
      title: `${name} commented on your post`,
      content: text.slice(0, 120),
      post_id: post.id,
      comment_id: comment.id,
    });
    saveDatabase();
    res.json({ ok: true, comment, post: enrichPost(post) });
  });

  app.post('/api/social/comments/:id/react', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const cid = String(req.params.id);
    const reaction = String(req.body?.reaction || 'moon_like');
    let updatedPost: PostRecord | null = null;
    for (const p of db.posts) {
      const c = (p.comments || []).find((x) => String(x.id) === cid) || (p.photo_comments || []).find((x) => String(x.id) === cid);
      if (c) {
        c.reactions = c.reactions || {};
        if (c.reactions[uid] === reaction && req.body?.toggle !== false) delete c.reactions[uid];
        else c.reactions[uid] = reaction;
        updatedPost = p;
        break;
      }
    }
    if (updatedPost) saveDatabase();
    res.json({ ok: true, post: updatedPost ? enrichPost(updatedPost) : null });
  });

  app.patch('/api/social/comments/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const cid = String(req.params.id);
    const text = String(req.body?.text || '').trim().slice(0, 2000);
    if (!text) {
      res.status(400).json({ error: 'Comment text required.' });
      return;
    }
    let updatedPost: PostRecord | null = null;
    for (const p of db.posts) {
      const c = (p.comments || []).find((x) => String(x.id) === cid) || (p.photo_comments || []).find((x) => String(x.id) === cid);
      if (c) {
        if (c.user_id !== uid && !isAdminUser(req.authUser)) {
          res.status(403).json({ error: 'Permission denied.' });
          return;
        }
        c.text = text;
        updatedPost = p;
        break;
      }
    }
    if (!updatedPost) {
      res.status(404).json({ error: 'Comment not found.' });
      return;
    }
    saveDatabase();
    res.json({ ok: true, post: enrichPost(updatedPost) });
  });

  app.delete('/api/social/comments/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const cid = String(req.params.id);
    let updatedPost: PostRecord | null = null;
    for (const p of db.posts) {
      const cIdx = (p.comments || []).findIndex((x) => String(x.id) === cid);
      if (cIdx >= 0) {
        if (p.comments[cIdx].user_id !== uid && p.user_id !== uid && !isAdminUser(req.authUser)) {
          res.status(403).json({ error: 'Permission denied.' });
          return;
        }
        p.comments.splice(cIdx, 1);
        updatedPost = p;
        break;
      }
      const pcIdx = (p.photo_comments || []).findIndex((x) => String(x.id) === cid);
      if (pcIdx >= 0) {
        if (p.photo_comments[pcIdx].user_id !== uid && p.user_id !== uid && !isAdminUser(req.authUser)) {
          res.status(403).json({ error: 'Permission denied.' });
          return;
        }
        p.photo_comments.splice(pcIdx, 1);
        updatedPost = p;
        break;
      }
    }
    if (!updatedPost) {
      res.status(404).json({ error: 'Comment not found.' });
      return;
    }
    saveDatabase();
    res.json({ ok: true, post: enrichPost(updatedPost) });
  });

  app.get('/api/social/comments/:id/likes', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const cid = String(req.params.id);
    const likers: Array<Record<string, unknown>> = [];
    for (const p of db.posts) {
      const c = (p.comments || []).find((x) => String(x.id) === cid) || (p.photo_comments || []).find((x) => String(x.id) === cid);
      if (c && c.reactions) {
        for (const [uid, react] of Object.entries(c.reactions)) {
          const prof = getProfile(uid);
          likers.push({ user_id: uid, user_name: displayName(uid), avatar_url: prof.avatar_url, reaction: react });
        }
        break;
      }
    }
    res.json({ ok: true, likers });
  });

  app.post('/api/social/posts/:id/view', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const pid = String(req.params.id);
    const post = db.posts.find((p) => String(p.id) === pid);
    if (post) {
      post.views_count = (post.views_count || 0) + 1;
      saveDatabase();
    }
    res.json({ ok: true, views_count: post?.views_count || 0 });
  });

  app.post('/api/social/posts/:id/share', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const pid = String(req.params.id);
    const post = db.posts.find((p) => String(p.id) === pid);
    if (post) {
      post.shares_count = (post.shares_count || 0) + 1;
      saveDatabase();
    }
    res.json({ ok: true, shares_count: post?.shares_count || 0 });
  });

  // --- STORIES & REELS ---
  app.get('/api/social/stories', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
    const now = Date.now();
    const localList = db.stories
      .filter((s) => !s.archived && (!s.expires_at || Date.parse(s.expires_at) > now))
      .map((s) => {
        const prof = db.profiles[s.user_id];
        return {
          ...s,
          user_name: prof ? displayName(s.user_id) : s.user_name || 'Moon Star',
          author_avatar: prof && !isDefaultAvatarUrl(prof.avatar_url) ? prof.avatar_url : s.author_avatar || '/pwa-192x192.png',
        };
      });
    try {
      const sbRows = await querySupabaseRest(
        `moon_stories?select=id,user_id,media_url,media_path,media_type,caption,effect,created_at,expires_at&expires_at=gt.${encodeURIComponent(new Date().toISOString())}&order=created_at.desc&limit=60`
      );
      if (Array.isArray(sbRows) && sbRows.length) {
        const seen = new Set(localList.map((x) => x.media_url));
        for (const r of sbRows) {
          const mediaUrl = String(r.media_url || '');
          if (!mediaUrl || seen.has(mediaUrl)) continue;
          const uid = String(r.user_id || '');
          const prof = db.profiles[uid];
          localList.push({
            id: String(r.id || `sb-story-${Date.now()}`),
            user_id: uid,
            user_name: prof ? displayName(uid) : 'Moon Star',
            author_avatar: prof?.avatar_url || '/pwa-192x192.png',
            media_url: mediaUrl,
            media_type: r.media_type === 'video' ? 'video' : 'photo',
            caption: String(r.caption || ''),
            effect: String(r.effect || 'Natural'),
            archived: false,
            expires_at: String(r.expires_at || new Date(Date.now() + 86400000).toISOString()),
            created_at: String(r.created_at || new Date().toISOString()),
          });
        }
      }
    } catch {
      // ignore Supabase stories fallback error
    }
    res.json({ ok: true, stories: localList });
  });

  app.get('/api/social/stories/archive', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    res.json({ ok: true, stories: db.stories.filter((s) => s.user_id === uid && s.archived) });
  });

  app.post('/api/social/stories', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const story: StoryRecord = {
      id: `story-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      user_id: uid,
      user_name: displayName(uid),
      author_avatar: prof.avatar_url,
      media_url: String(req.body?.media_url || ''),
      media_type: req.body?.media_type === 'video' ? 'video' : 'photo',
      caption: String(req.body?.caption || '').slice(0, 500),
      effect: String(req.body?.effect || 'Natural'),
      archived: false,
      expires_at: new Date(Date.now() + 86400000).toISOString(),
      created_at: new Date().toISOString(),
    };
    db.stories.unshift(story);
    saveDatabase();
    res.json({ ok: true, story });
  });

  app.post('/api/social/stories/:id/archive', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const s = db.stories.find((x) => x.id === req.params.id && x.user_id === uid);
    if (!s) {
      res.status(404).json({ error: 'Story not found.' });
      return;
    }
    s.archived = req.body?.archived !== false;
    saveDatabase();
    res.json({ ok: true, story: s });
  });

  app.delete('/api/social/stories/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const idx = db.stories.findIndex((x) => x.id === req.params.id && x.user_id === uid);
    if (idx < 0) {
      res.status(404).json({ error: 'Story not found.' });
      return;
    }
    db.stories.splice(idx, 1);
    saveDatabase();
    res.json({ ok: true });
  });

  app.get('/api/social/reels', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    res.json({ ok: true, reels: db.reels.map((r) => enrichReel(r, uid)) });
  });

  app.post('/api/social/reels', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const activePage = prof.active_page_id ? db.pages.find((p) => p.id === prof.active_page_id && p.owner_id === uid) : null;
    const reel: ReelRecord = {
      id: `reel-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      user_id: uid,
      user_name: activePage ? activePage.name : displayName(uid),
      author_avatar: activePage ? activePage.avatar_url : prof.avatar_url,
      page_id: activePage?.id,
      page_name: activePage?.name,
      media_url: String(req.body?.media_url || ''),
      media_type: req.body?.media_type === 'photo' ? 'photo' : 'video',
      caption: String(req.body?.caption || '').slice(0, 600),
      effect: String(req.body?.effect || 'Natural'),
      likes: [],
      comments: [],
      views_count: 1,
      created_at: new Date().toISOString(),
    };
    db.reels.unshift(reel);
    saveDatabase();
    res.json({ ok: true, reel: enrichReel(reel, uid) });
  });

  app.post('/api/social/reels/:id/like', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const reel = db.reels.find((r) => r.id === req.params.id);
    if (!reel) {
      res.status(404).json({ error: 'Reel not found.' });
      return;
    }
    reel.likes = reel.likes || [];
    const idx = reel.likes.indexOf(uid);
    if (idx >= 0) reel.likes.splice(idx, 1);
    else {
      reel.likes.push(uid);
      createNotification({
        to_user_id: reel.user_id,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'reel_like',
        title: `${displayName(uid)} liked your Reel`,
        content: reel.caption.slice(0, 80) || 'Watched your Moon Reel',
      });
    }
    saveDatabase();
    res.json({ ok: true, likes_count: reel.likes.length, liked_by_me: reel.likes.includes(uid) });
  });

  app.post('/api/social/reels/:id/comments', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const reel = db.reels.find((r) => r.id === req.params.id);
    if (!reel) {
      res.status(404).json({ error: 'Reel not found.' });
      return;
    }
    const text = String(req.body?.text || '').trim().slice(0, 1000);
    if (!text) {
      res.status(400).json({ error: 'Comment text required.' });
      return;
    }
    const comment: ReelComment = {
      id: `rc-${Date.now()}`,
      user_id: uid,
      user_name: displayName(uid),
      author_avatar: getProfile(uid).avatar_url,
      text,
      created_at: new Date().toISOString(),
    };
    reel.comments = reel.comments || [];
    reel.comments.push(comment);
    createNotification({
      to_user_id: reel.user_id,
      actor_id: uid,
      actor_name: displayName(uid),
      actor_avatar: getProfile(uid).avatar_url,
      type: 'reel_comment',
      title: `${displayName(uid)} commented on your Reel`,
      content: text.slice(0, 100),
    });
    saveDatabase();
    res.json({ ok: true, comment, comments: reel.comments });
  });

  app.post('/api/social/reels/:id/view', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const reel = db.reels.find((r) => r.id === req.params.id);
    if (reel) {
      reel.views_count = (reel.views_count || 0) + 1;
      saveDatabase();
    }
    res.json({ ok: true, views_count: reel?.views_count || 0 });
  });

  // --- FRIENDS & NOTIFICATIONS ---
  app.get('/api/social/friends', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json({ ok: true, ...buildFriendsPayload(req.authUser!.id) });
  });

  app.post('/api/social/friends/request', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const targetId = String(req.body?.targetUserId || '').trim();
    if (!targetId || targetId === uid) {
      res.status(400).json({ error: 'Invalid friend target.' });
      return;
    }
    if (!db.profiles[targetId]) {
      const tp = req.body?.targetProfile;
      if (tp && typeof tp === 'object') {
        upsertImportedProfile({ ...tp, id: targetId }, false);
      } else {
        getProfile(targetId);
      }
    }
    if (areFriends(uid, targetId)) {
      res.json({ ok: true, status: 'friends' });
      return;
    }
    const existing = db.friendRequests.find(
      (r) => r.from_id === uid && r.to_id === targetId && r.status === 'pending'
    );
    if (!existing) {
      const freq: FriendRequestRecord = {
        id: `fr-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
        from_id: uid,
        to_id: targetId,
        status: 'pending',
        created_at: new Date().toISOString(),
      };
      db.friendRequests.unshift(freq);
      createNotification({
        to_user_id: targetId,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'friend_request',
        title: 'New Friend Request',
        content: `${displayName(uid)} sent you a friend request`,
        request_id: freq.id,
      });
      saveDatabase();
    }
    res.json({ ok: true });
  });

  app.post('/api/social/friends/respond', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const { requestId, action } = req.body || {};
    const freq = db.friendRequests.find((r) => r.id === requestId && r.status === 'pending');
    if (!freq) {
      res.status(404).json({ error: 'Friend request not found.' });
      return;
    }
    if (action === 'cancel' && freq.from_id === uid) {
      freq.status = 'declined';
    } else if (freq.to_id === uid) {
      if (action === 'accept') {
        freq.status = 'accepted';
        if (!areFriends(freq.from_id, freq.to_id)) {
          db.friendships.push([freq.from_id, freq.to_id]);
        }
        createNotification({
          to_user_id: freq.from_id,
          actor_id: uid,
          actor_name: displayName(uid),
          actor_avatar: getProfile(uid).avatar_url,
          type: 'friend_accept',
          title: 'Friend Request Accepted',
          content: `${displayName(uid)} accepted your friend request!`,
        });
      } else {
        freq.status = 'declined';
      }
    }
    saveDatabase();
    res.json({ ok: true });
  });

  app.post('/api/social/friends/unfriend', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const targetId = String(req.body?.targetUserId || '');
    db.friendships = db.friendships.filter(
      ([a, b]) => !((a === uid && b === targetId) || (a === targetId && b === uid))
    );
    saveDatabase();
    res.json({ ok: true });
  });

  app.post('/api/social/friends/suggestions/dismiss', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const targetId = String(req.body?.targetUserId || '');
    db.dismissedSuggestions[uid] = db.dismissedSuggestions[uid] || [];
    if (targetId && !db.dismissedSuggestions[uid].includes(targetId)) {
      db.dismissedSuggestions[uid].push(targetId);
      saveDatabase();
    }
    res.json({ ok: true });
  });

  app.get('/api/social/notifications', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const list = db.notifications.filter((n) => n.to_user_id === uid);
    res.json({ ok: true, notifications: list, unreadCount: list.filter((n) => !n.is_read).length });
  });

  app.post('/api/social/notifications/read', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const nid = req.body?.notificationId;
    for (const n of db.notifications) {
      if (n.to_user_id === uid && (!nid || n.id === nid)) n.is_read = true;
    }
    saveDatabase();
    const unreadCount = db.notifications.filter((n) => n.to_user_id === uid && !n.is_read).length;
    res.json({ ok: true, unreadCount });
  });

  // --- GROUPS & PAGES ---
  app.get('/api/social/groups', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const list = db.groups.map((g) => ({
      ...g,
      rules_text: g.rules || '',
      members_count: g.member_ids.length,
      is_member: g.member_ids.includes(uid),
      is_pending: g.pending_ids.includes(uid),
      is_admin: g.creator_id === uid || (g.co_admins || []).includes(uid),
      is_mod: (g.moderators || []).includes(uid),
    }));
    res.json({ ok: true, groups: list });
  });

  app.post('/api/social/groups', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const name = String(req.body?.name || '').trim().slice(0, 80);
    if (!name) {
      res.status(400).json({ error: 'Group name required.' });
      return;
    }
    const grp: GroupRecord = {
      id: `grp-${Date.now()}`,
      name,
      category: String(req.body?.category || 'General'),
      privacy: req.body?.privacy === 'Private' ? 'Private' : 'Public',
      description: String(req.body?.description || '').slice(0, 600),
      rules: String(req.body?.rules_text || req.body?.rules || '').slice(0, 1000),
      avatar_url: String(req.body?.avatar_url || ''),
      cover_url: String(req.body?.cover_url || '/og-group.jpg'),
      creator_id: uid,
      co_admins: [],
      moderators: [],
      member_ids: [uid],
      pending_ids: [],
      created_at: new Date().toISOString(),
    };
    db.groups.unshift(grp);
    saveDatabase();
    res.json({ ok: true, group: { ...grp, rules_text: grp.rules || '', members_count: 1, is_member: true, is_admin: true } });
  });

  app.get('/api/social/groups/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const g = db.groups.find((x) => x.id === req.params.id);
    if (!g) {
      res.status(404).json({ error: 'Group not found.' });
      return;
    }
    const grpPosts = db.posts.filter((p) => p.group_id === g.id);
    const coAdmins = g.co_admins || [];
    const mods = g.moderators || [];
    const membersWithRoles = g.member_ids.map((id) => ({
      ...getProfile(id),
      role: id === g.creator_id || coAdmins.includes(id) ? 'admin' : mods.includes(id) ? 'moderator' : 'member',
    }));
    res.json({
      ok: true,
      group: {
        ...g,
        rules_text: g.rules || '',
        members_count: g.member_ids.length,
        is_member: g.member_ids.includes(uid),
        is_pending: g.pending_ids.includes(uid),
        is_admin: g.creator_id === uid || coAdmins.includes(uid),
        is_mod: mods.includes(uid),
      },
      posts: grpPosts,
      members: membersWithRoles,
      pendingMembers: g.pending_ids.map((id) => getProfile(id)),
      pendingProfiles: g.pending_ids.map((id) => getProfile(id)),
    });
  });

  app.post('/api/social/groups/:id/join', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const g = db.groups.find((x) => x.id === req.params.id);
    if (!g) {
      res.status(404).json({ error: 'Group not found.' });
      return;
    }
    if (g.member_ids.includes(uid)) {
      g.member_ids = g.member_ids.filter((id) => id !== uid);
      g.co_admins = (g.co_admins || []).filter((id) => id !== uid);
      g.moderators = (g.moderators || []).filter((id) => id !== uid);
    } else if (g.privacy === 'Private' && !g.is_birthday_group) {
      if (!g.pending_ids.includes(uid)) {
        g.pending_ids.push(uid);
        createNotification({
          to_user_id: g.creator_id,
          actor_id: uid,
          actor_name: displayName(uid),
          actor_avatar: getProfile(uid).avatar_url,
          type: 'group_request',
          title: `New join request for ${g.name}`,
          content: `${displayName(uid)} requested to join ${g.name}.`,
          group_id: g.id,
        });
      }
    } else if (g.is_birthday_group) {
      const prof = getProfile(uid);
      if (Number(prof.birth_month) === g.birth_month && prof.birthday_verified) {
        g.member_ids.push(uid);
      } else {
        res.status(403).json({ error: 'Upload a matching Birth Certificate below to join this Birthday Month group.' });
        return;
      }
    } else {
      g.member_ids.push(uid);
    }
    saveDatabase();
    res.json({ ok: true });
  });

  app.patch('/api/social/groups/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const g = db.groups.find((x) => x.id === req.params.id);
    const isGrpAdmin = Boolean(g && (g.creator_id === uid || (g.co_admins || []).includes(uid) || (g.moderators || []).includes(uid) || isAdminUser(req.authUser)));
    if (!g || !isGrpAdmin) {
      res.status(403).json({ error: 'Group admin or moderator required.' });
      return;
    }
    const b = req.body || {};
    if (typeof b.name === 'string' && b.name.trim()) g.name = b.name.trim().slice(0, 80);
    if (typeof b.category === 'string') g.category = b.category.slice(0, 60);
    if (typeof b.privacy === 'string') g.privacy = b.privacy === 'Private' ? 'Private' : 'Public';
    if (typeof b.description === 'string') g.description = b.description.slice(0, 600);
    if (typeof b.rules_text === 'string' || typeof b.rules === 'string') {
      g.rules = String(b.rules_text ?? b.rules ?? '').slice(0, 1000);
    }
    if (typeof b.avatar_url === 'string' && b.avatar_url) g.avatar_url = b.avatar_url;
    if (typeof b.cover_url === 'string' && b.cover_url) g.cover_url = b.cover_url;
    saveDatabase();
    res.json({ ok: true, group: { ...g, rules_text: g.rules || '' } });
  });

  app.post('/api/social/groups/:id/role', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const g = db.groups.find((x) => x.id === req.params.id);
    const isGrpAdmin = Boolean(g && (g.creator_id === uid || (g.co_admins || []).includes(uid) || isAdminUser(req.authUser)));
    if (!g || !isGrpAdmin) {
      res.status(403).json({ error: 'Group admin required.' });
      return;
    }
    const targetId = String(req.body?.targetUserId || '');
    const action = String(req.body?.action || '');
    if (!targetId || targetId === g.creator_id) {
      res.status(400).json({ error: 'Cannot change creator role.' });
      return;
    }
    g.co_admins = g.co_admins || [];
    g.moderators = g.moderators || [];
    if (action === 'remove' || action === 'remove_member') {
      g.member_ids = g.member_ids.filter((id) => id !== targetId);
      g.co_admins = g.co_admins.filter((id) => id !== targetId);
      g.moderators = g.moderators.filter((id) => id !== targetId);
    } else if (action === 'promote_admin') {
      if (!g.co_admins.includes(targetId)) g.co_admins.push(targetId);
      g.moderators = g.moderators.filter((id) => id !== targetId);
      createNotification({
        to_user_id: targetId,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'group_role',
        title: `Promoted to Admin in ${g.name}`,
        content: `${displayName(uid)} made you a co-admin of ${g.name}.`,
        group_id: g.id,
      });
    } else if (action === 'promote_mod') {
      if (!g.moderators.includes(targetId)) g.moderators.push(targetId);
      g.co_admins = g.co_admins.filter((id) => id !== targetId);
      createNotification({
        to_user_id: targetId,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'group_role',
        title: `Promoted to Moderator in ${g.name}`,
        content: `${displayName(uid)} made you a moderator of ${g.name}.`,
        group_id: g.id,
      });
    } else if (action === 'demote_member') {
      g.co_admins = g.co_admins.filter((id) => id !== targetId);
      g.moderators = g.moderators.filter((id) => id !== targetId);
    }
    saveDatabase();
    res.json({ ok: true, group: g });
  });

  app.post('/api/social/groups/:id/approve', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const g = db.groups.find((x) => x.id === req.params.id);
    const canApprove = Boolean(g && (g.creator_id === uid || (g.co_admins || []).includes(uid) || (g.moderators || []).includes(uid)));
    if (!g || !canApprove) {
      res.status(403).json({ error: 'Group admin or moderator required.' });
      return;
    }
    const targetId = String(req.body?.targetUserId || req.body?.userId || '');
    g.pending_ids = g.pending_ids.filter((id) => id !== targetId);
    const shouldApprove = req.body?.approve !== false && req.body?.action !== 'decline';
    if (shouldApprove && targetId && !g.member_ids.includes(targetId)) {
      g.member_ids.push(targetId);
      createNotification({
        to_user_id: targetId,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'group_approved',
        title: `Welcome to ${g.name}`,
        content: `Your request to join ${g.name} was approved.`,
        group_id: g.id,
      });
    }
    saveDatabase();
    res.json({ ok: true });
  });

  app.post('/api/social/groups/:id/invite', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const g = db.groups.find((x) => x.id === req.params.id);
    const targetId = String(req.body?.targetUserId || req.body?.userId || '');
    if (g && targetId && db.profiles[targetId]) {
      if (!g.member_ids.includes(targetId)) g.member_ids.push(targetId);
      createNotification({
        to_user_id: targetId,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'group_invite',
        title: `Invited to ${g.name}`,
        content: `${displayName(uid)} added you to ${g.name}`,
        group_id: g.id,
      });
      saveDatabase();
    }
    res.json({ ok: true });
  });

  app.post('/api/social/groups/:id/verify-birthday', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const g = db.groups.find((x) => x.id === req.params.id);
    if (!g || !g.is_birthday_group) {
      res.status(404).json({ error: 'Birthday group not found.' });
      return;
    }
    const certUrl = String(req.body?.birth_certificate_url || req.body?.certificateUrl || '').trim();
    const bMonth = Number(req.body?.birthMonth || g.birth_month);
    const bDay = Number(req.body?.birthDay || 1);
    const bYear = Number(req.body?.birthYear || 1995);
    if (!certUrl || bMonth !== Number(g.birth_month)) {
      res.status(400).json({ error: 'Certificate must match this Birthday Month Group.' });
      return;
    }
    const autoApprove = isAdminUser(req.authUser);
    const prof = getProfile(uid);
    prof.birth_month = bMonth;
    prof.birth_day = bDay;
    prof.birth_year = bYear;
    prof.birth_certificate_url = certUrl;
    prof.birthday_verified = autoApprove;
    prof.birthday_verification_status = autoApprove ? 'approved' : 'pending';
    prof.birthday_cert_submitted_at = new Date().toISOString();
    if (!g.member_ids.includes(uid)) g.member_ids.push(uid);
    g.verified_member_ids = g.verified_member_ids || [];
    if (autoApprove && !g.verified_member_ids.includes(uid)) {
      g.verified_member_ids.push(uid);
    }
    if (!autoApprove) {
      const adminAcct = db.users.find((u) => isAdminUser(u));
      if (adminAcct) {
        createNotification({
          to_user_id: adminAcct.id,
          actor_id: uid,
          actor_name: displayName(uid),
          actor_avatar: prof.avatar_url,
          type: 'birthday_review',
          title: 'Birthday Certificate Pending Review',
          content: `${displayName(uid)} submitted a birth certificate for ${g.name}.`,
          group_id: g.id,
        });
      }
    }
    saveDatabase();
    res.json({
      ok: true,
      pending_review: !autoApprove,
      profile: prof,
      message: autoApprove
        ? 'Birthday verified and added to group.'
        : 'Birth certificate submitted for admin verification. You have joined the group while verification is pending.',
    });
  });

  app.post('/api/social/groups/:id/posts', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const g = db.groups.find((x) => x.id === req.params.id);
    if (!g) {
      res.status(404).json({ error: 'Group not found.' });
      return;
    }
    const prof = getProfile(uid);
    const post: PostRecord = {
      id: db.nextPostId++,
      user_id: uid,
      user_name: displayName(uid),
      author_avatar: prof.avatar_url,
      caption: String(req.body?.caption || '').slice(0, 4000),
      bg_style: String(req.body?.bg_style || ''),
      privacy: g.privacy,
      group_id: g.id,
      group_name: g.name,
      post_photos: Array.isArray(req.body?.post_photos) ? req.body.post_photos.slice(0, 4) : [],
      reactions_map: {},
      reactions_list: [],
      comments: [],
      photo_comments: [],
      photo_reactions: [],
      views_count: 1,
      shares_count: 0,
      created_at: new Date().toISOString(),
    };
    db.posts.unshift(post);
    saveDatabase();
    res.json({ ok: true, post });
  });

  app.delete('/api/social/groups/:id/posts/:postId', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const g = db.groups.find((x) => x.id === req.params.id);
    const pid = Number(req.params.postId);
    const idx = db.posts.findIndex((p) => p.id === pid && p.group_id === req.params.id);
    if (idx < 0) {
      res.status(404).json({ error: 'Group post not found.' });
      return;
    }
    const post = db.posts[idx];
    if (post.user_id !== uid && g?.creator_id !== uid) {
      res.status(403).json({ error: 'Permission denied.' });
      return;
    }
    db.posts.splice(idx, 1);
    saveDatabase();
    res.json({ ok: true });
  });

  app.get('/api/social/pages', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const pages = db.pages.map((p) => ({
      ...p,
      likes_count: p.likes.length,
      followers_count: p.followers.length,
      is_liked: p.likes.includes(uid),
      is_following: p.followers.includes(uid),
      is_owner: p.owner_id === uid || p.roles?.[uid] === 'admin',
      my_role: p.owner_id === uid ? 'owner' : p.roles?.[uid] || null,
    }));
    res.json({ ok: true, pages });
  });

  app.post('/api/social/pages', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const name = String(req.body?.name || '').trim().slice(0, 80);
    if (!name) {
      res.status(400).json({ error: 'Page name required.' });
      return;
    }
    const rawUser = String(req.body?.username || '').trim().toLowerCase().replace(/[^a-z0-9_.]/g, '');
    const pg: PageRecord = {
      id: `page-${Date.now()}`,
      name,
      username: rawUser || undefined,
      category: String(req.body?.category || 'Digital Creator'),
      bio: String(req.body?.bio || '').slice(0, 500),
      description: String(req.body?.description || req.body?.bio || '').slice(0, 600),
      city: String(req.body?.city || '').slice(0, 80) || undefined,
      website: String(req.body?.website || ''),
      contact: String(req.body?.contact || ''),
      avatar_url: String(req.body?.avatar_url || '/pwa-192x192.png'),
      cover_url: String(req.body?.cover_url || '/og-metamoon.jpg'),
      owner_id: uid,
      roles: {},
      likes: [uid],
      followers: [uid],
      verified: false,
      created_at: new Date().toISOString(),
    };
    db.pages.unshift(pg);
    saveDatabase();
    res.json({ ok: true, page: pg });
  });

  app.get('/api/social/pages/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const pg = db.pages.find((p) => p.id === req.params.id);
    if (!pg) {
      res.status(404).json({ error: 'Page not found.' });
      return;
    }
    const pagePosts = db.posts.filter((p) => p.page_id === pg.id);
    const pageReels = db.reels.filter((r) => r.page_id === pg.id).map((r) => enrichReel(r, uid));
    const photos: Array<{ photo_url: string; post_id: number | string }> = [];
    for (const p of pagePosts) {
      for (const ph of p.post_photos || []) photos.push({ photo_url: ph.photo_url, post_id: p.id });
    }
    const views = pagePosts.reduce((s, p) => s + (p.views_count || 0), 0) + pageReels.reduce((s, r) => s + (r.views_count || 0), 0);
    const engagements =
      pagePosts.reduce((s, p) => s + p.reactions_list.length + p.comments.length, 0) +
      pageReels.reduce((s, r) => s + r.likes.length + r.comments.length, 0);
    const rolesList = Object.entries(pg.roles || {}).map(([userId, role]) => ({
      ...getProfile(userId),
      user_id: userId,
      role,
    }));
    const myRole = pg.owner_id === uid ? 'owner' : pg.roles?.[uid] || null;
    res.json({
      ok: true,
      page: {
        ...pg,
        likes_count: pg.likes.length,
        followers_count: pg.followers.length,
        is_liked: pg.likes.includes(uid),
        is_following: pg.followers.includes(uid),
        is_owner: pg.owner_id === uid || myRole === 'admin',
        my_role: myRole,
        monetization: {
          eligible: pg.followers.length >= 2,
          followersProgress: Math.min(100, Math.round((pg.followers.length / 100) * 100)),
          views,
          viewsProgress: Math.min(100, Math.round((views / 500) * 100)),
          engagements,
          strikes: 0,
          estimated_ejemma: Number((views * 0.045 + engagements * 0.12).toFixed(2)),
          note: 'Monetization tracks original Page posts, Reels views, and follower growth.',
        },
      },
      posts: pagePosts,
      reels: pageReels,
      photos,
      followers: pg.followers.map((id) => getProfile(id)),
      roles: rolesList,
    });
  });

  app.patch('/api/social/pages/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const pg = db.pages.find((p) => p.id === req.params.id && (p.owner_id === uid || p.roles?.[uid] === 'admin'));
    if (!pg) {
      res.status(403).json({ error: 'Only Page owner or admin can edit.' });
      return;
    }
    const b = req.body || {};
    if (typeof b.name === 'string' && b.name.trim()) pg.name = b.name.trim().slice(0, 80);
    if (typeof b.username === 'string') pg.username = b.username.trim().toLowerCase().replace(/[^a-z0-9_.]/g, '') || undefined;
    if (typeof b.category === 'string') pg.category = b.category;
    if (typeof b.bio === 'string') {
      pg.bio = b.bio;
      pg.description = b.bio;
    }
    if (typeof b.city === 'string') pg.city = b.city.slice(0, 80);
    if (typeof b.website === 'string') pg.website = b.website;
    if (typeof b.contact === 'string') pg.contact = b.contact;
    if (typeof b.avatar_url === 'string') pg.avatar_url = b.avatar_url;
    if (typeof b.cover_url === 'string') pg.cover_url = b.cover_url;
    saveDatabase();
    res.json({ ok: true, page: pg });
  });

  app.post('/api/social/pages/:id/follow', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const pg = db.pages.find((p) => p.id === req.params.id);
    if (!pg) {
      res.status(404).json({ error: 'Page not found.' });
      return;
    }
    const mode = req.body?.action === 'like' ? 'likes' : 'followers';
    const arr = pg[mode];
    const idx = arr.indexOf(uid);
    if (idx >= 0) {
      arr.splice(idx, 1);
    } else {
      arr.push(uid);
      if (pg.owner_id !== uid) {
        createNotification({
          to_user_id: pg.owner_id,
          actor_id: uid,
          actor_name: displayName(uid),
          actor_avatar: getProfile(uid).avatar_url,
          type: mode === 'likes' ? 'page_like' : 'page_follow',
          title: `${displayName(uid)} ${mode === 'likes' ? 'liked' : 'followed'} ${pg.name}`,
          content: `${pg.name} now has ${pg.followers.length} follower(s) and ${pg.likes.length} like(s).`,
          page_id: pg.id,
        });
      }
    }
    saveDatabase();
    res.json({ ok: true, likes_count: pg.likes.length, followers_count: pg.followers.length });
  });

  app.post('/api/social/pages/:id/role', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const pg = db.pages.find((p) => p.id === req.params.id && p.owner_id === uid);
    if (!pg) {
      res.status(403).json({ error: 'Only Page owner can manage Page roles.' });
      return;
    }
    const targetId = String(req.body?.targetUserId || '').trim();
    const role = String(req.body?.role || 'moderator').toLowerCase();
    if (!targetId || targetId === pg.owner_id) {
      res.status(400).json({ error: 'Valid target user required.' });
      return;
    }
    pg.roles = pg.roles || {};
    if (role === 'remove') {
      delete pg.roles[targetId];
    } else if (['admin', 'moderator', 'editor'].includes(role)) {
      pg.roles[targetId] = role;
      createNotification({
        to_user_id: targetId,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'page_role',
        title: `New role on ${pg.name}`,
        content: `${displayName(uid)} assigned you as ${role.toUpperCase()} on ${pg.name}.`,
        page_id: pg.id,
      });
    }
    saveDatabase();
    res.json({ ok: true, roles: pg.roles });
  });

  app.post('/api/social/pages/:id/posts', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const pg = db.pages.find(
      (p) => p.id === req.params.id && (p.owner_id === uid || ['admin', 'moderator', 'editor'].includes(String(p.roles?.[uid] || '')))
    );
    if (!pg) {
      res.status(403).json({ error: 'Only Page owner or delegated team can publish Page posts.' });
      return;
    }
    const post: PostRecord = {
      id: db.nextPostId++,
      user_id: uid,
      user_name: pg.name,
      author_avatar: pg.avatar_url,
      page_id: pg.id,
      page_name: pg.name,
      caption: String(req.body?.caption || '').slice(0, 4000),
      bg_style: String(req.body?.bg_style || ''),
      privacy: 'Public',
      post_photos: Array.isArray(req.body?.post_photos) ? req.body.post_photos.slice(0, 4) : [],
      reactions_map: {},
      reactions_list: [],
      comments: [],
      photo_comments: [],
      photo_reactions: [],
      views_count: 1,
      shares_count: 0,
      created_at: new Date().toISOString(),
    };
    db.posts.unshift(post);
    saveDatabase();
    res.json({ ok: true, post });
  });

  // --- BIRTHDAYS & MUSIC ---
  app.get('/api/social/birthdays', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json({ ok: true, ...buildBirthdaysToday(req.authUser!.id) });
  });

  app.get('/api/social/birthdays/supersonic/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const celeb = getProfile(req.params.id);
    const wishes = db.birthdayWishes.filter((w) => w.to_user_id === celeb.id);
    const photos = db.posts
      .filter((p) => p.user_id === celeb.id)
      .flatMap((p) => p.post_photos || [])
      .map((ph) => ph.photo_url)
      .slice(0, 6);
    res.json({
      ok: true,
      celebrant: {
        id: celeb.id,
        name: `${celeb.first_name} ${celeb.last_name}`.trim(),
        avatar_url: celeb.avatar_url,
        verified: Boolean(celeb.birthday_verified),
      },
      photos,
      wishes,
    });
  });

  app.post('/api/social/birthdays/wish/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const text = String(req.body?.text || 'Happy Supersonic Birthday! 🎂🌙').trim().slice(0, 400);
    const wish = {
      id: `bw-${Date.now()}`,
      to_user_id: req.params.id,
      from_user_id: uid,
      from_name: displayName(uid),
      text,
      reactions: [] as string[],
      comments: [] as Array<{ id: string; user_id: string; user_name: string; text: string; created_at: string }>,
      created_at: new Date().toISOString(),
    };
    db.birthdayWishes.unshift(wish);
    createNotification({
      to_user_id: req.params.id,
      actor_id: uid,
      actor_name: displayName(uid),
      actor_avatar: getProfile(uid).avatar_url,
      type: 'birthday',
      title: '🎂 Birthday Wish',
      content: text,
    });
    saveDatabase();
    res.json({ ok: true, wish });
  });

  app.post('/api/social/birthdays/wishes/:id/react', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const wish = db.birthdayWishes.find((w) => w.id === req.params.id) as any;
    if (!wish) {
      res.status(404).json({ error: 'Birthday wish not found.' });
      return;
    }
    wish.reactions = Array.isArray(wish.reactions) ? wish.reactions : [];
    const idx = wish.reactions.indexOf(uid);
    if (idx >= 0) wish.reactions.splice(idx, 1);
    else wish.reactions.push(uid);
    saveDatabase();
    res.json({ ok: true, wish });
  });

  app.post('/api/social/birthdays/wishes/:id/comment', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const wish = db.birthdayWishes.find((w) => w.id === req.params.id) as any;
    if (!wish) {
      res.status(404).json({ error: 'Birthday wish not found.' });
      return;
    }
    const text = String(req.body?.text || '').trim().slice(0, 400);
    if (!text) {
      res.status(400).json({ error: 'Reply text required.' });
      return;
    }
    wish.comments = Array.isArray(wish.comments) ? wish.comments : [];
    wish.comments.push({
      id: `bwc-${Date.now()}`,
      user_id: uid,
      user_name: displayName(uid),
      text,
      created_at: new Date().toISOString(),
    });
    saveDatabase();
    res.json({ ok: true, wish });
  });

  app.get('/api/social/pro/insights', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const myPosts = db.posts.filter((p) => p.user_id === uid);
    const myReels = db.reels.filter((r) => r.user_id === uid);
    const totalReactions = myPosts.reduce((s, p) => s + (p.reactions_list?.length || 0), 0) + myReels.reduce((s, r) => s + (r.likes?.length || 0), 0);
    const totalComments = myPosts.reduce((s, p) => s + (p.comments?.length || 0), 0) + myReels.reduce((s, r) => s + (r.comments?.length || 0), 0);
    const totalShares = myPosts.reduce((s, p) => s + (p.shares_count || 0), 0);
    const totalViews = myPosts.reduce((s, p) => s + (p.views_count || 0), 0) + myReels.reduce((s, r) => s + (r.views_count || 0), 0);
    const engagements = totalReactions + totalComments + totalShares;
    const engagementRate = totalViews > 0 ? Number(((engagements / totalViews) * 100).toFixed(1)) : engagements > 0 ? 100 : 0;
    const ownedPages = db.pages.filter((p) => p.owner_id === uid);
    const pageFollowers = ownedPages.reduce((s, p) => s + (p.followers?.length || 0), 0);
    const friendsCount = buildFriendsPayload(uid).friends.length;
    const salesCount = db.marketOrders.filter((o) => (o.seller_ids || []).includes(uid)).length;
    const topPosts = myPosts
      .slice()
      .sort((a, b) => (b.reactions_list.length + b.comments.length * 2) - (a.reactions_list.length + a.comments.length * 2))
      .slice(0, 5)
      .map((p) => ({
        id: p.id,
        caption: (p.caption || 'Photo post').slice(0, 70),
        reactions: p.reactions_list.length,
        comments: p.comments.length,
        shares: p.shares_count || 0,
        views: p.views_count || 0,
        created_at: p.created_at,
      }));
    const proNotifications = db.notifications
      .filter((n) => n.to_user_id === uid && ['pro_mode', 'monetization', 'market_order', 'share', 'reaction', 'comment'].includes(n.type))
      .slice(0, 12);
    res.json({
      ok: true,
      isPro: Boolean(prof.professional_mode),
      category: prof.category || 'Digital creator',
      headline: '',
      metrics: {
        postsCount: myPosts.length,
        reelsCount: myReels.length,
        pagesCount: ownedPages.length,
        totalViews,
        totalReactions,
        totalComments,
        totalShares,
        engagements,
        engagementRate,
        audienceReach: friendsCount + pageFollowers,
        friendsCount,
        pageFollowers,
        salesCount,
      },
      topPosts,
      proNotifications,
    });
  });

  app.get('/api/social/music', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    res.json({ ok: true, tracks: db.musicTracks });
  });

  app.post('/api/social/music', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const track: MusicTrackRecord = {
      id: `trk-${Date.now()}`,
      owner_id: uid,
      title: String(req.body?.title || 'Moon Track').slice(0, 120),
      artist: String(req.body?.artist || displayName(uid)).slice(0, 80),
      media_url: String(req.body?.media_url || ''),
      mime_type: String(req.body?.mime_type || 'audio/mpeg'),
      plays: 'New upload',
      tab: 'foryou',
      created_at: new Date().toISOString(),
    };
    db.musicTracks.unshift(track);
    saveDatabase();
    res.json({ ok: true, track });
  });

  // --- MONETIZATION, WALLET TOPUP/CASHOUT & EXCHANGE BANK ---
  app.get('/api/social/monetization', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const fx = await getServerFxRates();
    const ngnRate = Number(fx.rates.NGN) || 1600;

    const myPosts = db.posts.filter((p) => p.user_id === uid);
    const myReels = db.reels.filter((r) => r.user_id === uid);
    const views = myPosts.reduce((s, p) => s + (p.views_count || 0), 0) + myReels.reduce((s, r) => s + (r.views_count || 0), 0);
    const engagements =
      myPosts.reduce((s, p) => s + p.reactions_list.length + p.comments.length + (p.shares_count || 0), 0) +
      myReels.reduce((s, r) => s + r.likes.length + r.comments.length, 0);

    const viewsEarnings = Number((views * 0.045).toFixed(2));
    const engagementEarnings = Number((engagements * 0.12).toFixed(2));
    const balance = Number((prof.ej_balance || 0).toFixed(2));
    const grossEarned = Number(Math.max(balance, viewsEarnings + engagementEarnings + 25).toFixed(2));

    const postBreakdown = [
      ...myPosts.map((p) => {
        const eng = p.reactions_list.length + p.comments.length;
        return {
          kind: 'post',
          title: (p.caption || 'Photo Post').slice(0, 72),
          views: p.views_count || 0,
          engagements: eng,
          earnings_ejemma: Number(((p.views_count || 0) * 0.045 + eng * 0.12).toFixed(2)),
        };
      }),
      ...myReels.map((r) => {
        const eng = r.likes.length + r.comments.length;
        return {
          kind: 'reel',
          title: (r.caption || 'Moon Reel').slice(0, 72),
          views: r.views_count || 0,
          engagements: eng,
          earnings_ejemma: Number(((r.views_count || 0) * 0.045 + eng * 0.12).toFixed(2)),
        };
      }),
    ];

    const payoutMethod = db.payoutMethods.find((m) => m.user_id === uid) || null;
    const withdrawals = db.withdrawals.filter((w) => w.user_id === uid);
    const transactions = db.walletTransactions.filter((t) => t.user_id === uid);

    res.json({
      ok: true,
      fx: { ngnRate, date: fx.date, source: fx.provider },
      stats: {
        balance,
        grossEarned,
        balanceUsd: balance,
        balanceNgn: balance * ngnRate,
        views,
        totalViews: views,
        engagements,
        viewsEarnings,
        engagementEarnings,
        postsCount: myPosts.length,
        reelsCount: myReels.length,
      },
      postBreakdown,
      payoutMethod,
      withdrawals,
      transactions,
    });
  });

  app.post('/api/social/monetization/payout-method', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const method: PayoutMethodRecord = {
      id: `pm-${Date.now()}`,
      user_id: uid,
      method_type: String(req.body?.method_type || 'bank_transfer'),
      bank_name: String(req.body?.bank_name || ''),
      account_name: String(req.body?.account_name || ''),
      account_number: String(req.body?.account_number || ''),
      paypal_email: String(req.body?.paypal_email || ''),
      usdt_wallet: String(req.body?.usdt_wallet || ''),
      country: String(req.body?.country || 'Nigeria'),
      currency_code: String(req.body?.currency || req.body?.currency_code || 'NGN'),
      bank_code: String(req.body?.bank_code || ''),
      swift_code: String(req.body?.swift_code || ''),
      payout_provider: String(req.body?.payout_provider || 'wise'),
      created_at: new Date().toISOString(),
    };
    db.payoutMethods.unshift(method);
    saveDatabase();
    res.json({ ok: true, method });
  });

  app.post('/api/social/monetization/withdraw', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const amount = Number(req.body?.amount_ejemma || 0);
    const currency = String(req.body?.payout_currency || 'NGN');
    if (!Number.isFinite(amount) || amount < 5) {
      res.status(400).json({ error: 'Minimum withdrawal is 5 EJemma.' });
      return;
    }
    if ((prof.ej_balance || 0) < amount) {
      res.status(400).json({ error: 'Insufficient EJemma balance.' });
      return;
    }
    prof.ej_balance = Number(((prof.ej_balance || 0) - amount).toFixed(2));
    const withdrawal = {
      id: `wd-${Date.now()}`,
      user_id: uid,
      amount_ejemma: amount,
      payout_currency: currency,
      status: 'pending',
      created_at: new Date().toISOString(),
    };
    db.withdrawals.unshift(withdrawal);
    db.walletTransactions.unshift({
      id: `tx-${Date.now()}`,
      user_id: uid,
      title: `Withdrawal to ${currency}`,
      amount_ejemma: -amount,
      payout_currency: currency,
      status: 'pending',
      created_at: new Date().toISOString(),
    });
    saveDatabase();
    res.json({ ok: true, withdrawal, balance: prof.ej_balance });
  });

  app.post('/api/social/wallet/topup', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const amount = Math.max(5, Math.min(5000, Number(req.body?.amount ?? req.body?.amount_ejemma ?? 50)));
    const paymentRef = String(req.body?.paymentReference || req.body?.reference || '').trim();

    if (isAdminUser(req.authUser)) {
      prof.ej_balance = Number(((prof.ej_balance || 0) + amount).toFixed(2));
      db.walletTransactions.unshift({
        id: `tx-${Date.now()}`,
        user_id: uid,
        title: 'Admin Verified Wallet Top-Up',
        amount_ejemma: amount,
        payout_currency: 'USD',
        status: 'completed',
        created_at: new Date().toISOString(),
      });
      saveDatabase();
      res.json({ ok: true, balance: prof.ej_balance });
      return;
    }

    const paystackSecret = String(process.env.PAYSTACK_SECRET_KEY || '').trim();
    if (paymentRef && paystackSecret) {
      try {
        const vr = await fetch(`https://api.paystack.co/transaction/verify/${encodeURIComponent(paymentRef)}`, {
          headers: { Authorization: `Bearer ${paystackSecret}` },
        });
        const vj = (await vr.json()) as { status?: boolean; data?: { status?: string; amount?: number; currency?: string } };
        if (vr.ok && vj.status && vj.data?.status === 'success') {
          const alreadyCredited = db.walletTransactions.some((t) => t.title.includes(paymentRef));
          if (alreadyCredited) {
            res.status(409).json({ error: 'Payment reference already credited.' });
            return;
          }
          const fx = await getServerFxRates();
          const cur = String(vj.data.currency || 'NGN').toUpperCase();
          const major = Number(vj.data.amount || 0) / 100;
          const usdAmount = cur === 'USD' ? major : major / Number(fx.rates[cur] || 1600);
          const creditEj = Number(Math.max(1, usdAmount).toFixed(2));
          prof.ej_balance = Number(((prof.ej_balance || 0) + creditEj).toFixed(2));
          db.walletTransactions.unshift({
            id: `tx-${Date.now()}`,
            user_id: uid,
            title: `Paystack Top-Up (${paymentRef})`,
            amount_ejemma: creditEj,
            payout_currency: cur,
            status: 'completed',
            created_at: new Date().toISOString(),
          });
          saveDatabase();
          res.json({ ok: true, balance: prof.ej_balance });
          return;
        }
      } catch {
        // fall through to 402
      }
    }

    res.status(402).json({
      error: 'Direct top-up requires a verified Paystack/Flutterwave/Stripe payment checkout. Earn EJemma via views/engagements or contact an admin for verified creator credits.',
    });
  });

  app.post('/api/social/wallet/cashout', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const amount = Number(req.body?.amount_ejemma || 25);
    const cur = String(req.body?.currency || 'NGN');
    if (!Number.isFinite(amount) || amount < 5) {
      res.status(400).json({ error: 'Minimum cash-out is 5 EJemma.' });
      return;
    }
    if ((prof.ej_balance || 0) < amount) {
      res.status(400).json({ error: 'Insufficient EJemma balance.' });
      return;
    }
    prof.ej_balance = Number(((prof.ej_balance || 0) - amount).toFixed(2));
    db.walletTransactions.unshift({
      id: `tx-${Date.now()}`,
      user_id: uid,
      title: `Quick Cash-Out (${cur})`,
      amount_ejemma: -amount,
      payout_currency: cur,
      status: 'pending',
      created_at: new Date().toISOString(),
    });
    saveDatabase();
    res.json({ ok: true, balance: prof.ej_balance });
  });

  app.get('/api/social/exchange', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const fx = await getServerFxRates();
    const methods = db.payoutMethods.filter((m) => m.user_id === uid);
    const history = db.exchangeQuotes.filter((q) => q.user_id === uid && q.confirmed);
    res.json({
      ok: true,
      wallet: {
        total_earned: Math.max(prof.ej_balance || 0, 25),
        available_ejemma: prof.ej_balance || 0,
      },
      methods,
      history,
      fx: { rates: fx.rates, date: fx.date, provider: fx.provider, currencies: fx.currencies },
    });
  });

  app.post('/api/social/exchange/quote', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const amount = Number(req.body?.amount_ejemma || 0);
    const currency = String(req.body?.currency_code || 'GHS').toUpperCase();
    if (!Number.isFinite(amount) || amount < 10) {
      res.status(400).json({ error: 'Minimum exchange amount is 10 EJemma ($10.00).' });
      return;
    }
    const fx = await getServerFxRates();
    const rate = Number(fx.rates[currency] || 0);
    if (!rate) {
      res.status(400).json({ error: `Unsupported currency: ${currency}` });
      return;
    }
    const exFee = Number((amount * 0.02).toFixed(2));
    const wdFee = 0.5;
    const net = Number(Math.max(0, amount - exFee - wdFee).toFixed(2));
    const localAmount = Number((net * rate).toFixed(2));
    const quote: ExchangeQuoteRecord = {
      id: `q-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      user_id: uid,
      gross_ejemma: amount,
      exchange_fee_ejemma: exFee,
      withdrawal_fee_ejemma: wdFee,
      net_ejemma: net,
      currency_code: currency,
      usd_to_currency_rate: rate,
      local_payout_amount: localAmount,
      rate_as_of: fx.date,
      expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
    };
    db.exchangeQuotes.unshift(quote);
    saveDatabase();
    res.json({ ok: true, quote });
  });

  app.post('/api/social/exchange/confirm', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const quoteId = String(req.body?.quote_id || '');
    const payoutMethodId = String(req.body?.payout_method_id || '');
    const q = db.exchangeQuotes.find((x) => x.id === quoteId && x.user_id === uid);
    if (!q) {
      res.status(404).json({ error: 'Quote not found.' });
      return;
    }
    if (Date.parse(q.expires_at) <= Date.now()) {
      res.status(400).json({ error: 'Quote expired. Request a new quote.' });
      return;
    }
    if ((prof.ej_balance || 0) < q.gross_ejemma) {
      res.status(400).json({ error: 'Insufficient EJemma balance.' });
      return;
    }
    const pm = db.payoutMethods.find((m) => m.id === payoutMethodId && m.user_id === uid);
    prof.ej_balance = Number(((prof.ej_balance || 0) - q.gross_ejemma).toFixed(2));
    q.confirmed = true;
    q.payout_method_id = payoutMethodId;
    q.destination_country = pm?.country || 'Destination';
    q.status = 'pending';
    q.requested_at = new Date().toISOString();
    db.walletTransactions.unshift({
      id: `tx-${Date.now()}`,
      user_id: uid,
      title: `FX Exchange → ${q.local_payout_amount.toLocaleString()} ${q.currency_code}`,
      amount_ejemma: -q.gross_ejemma,
      payout_currency: q.currency_code,
      status: 'pending',
      created_at: new Date().toISOString(),
    });
    saveDatabase();
    res.json({ ok: true, exchange: q, balance: prof.ej_balance });
  });

  // --- MARKETPLACE & VERIFIED JOBS ---
  app.get('/api/market/products', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    res.json({ ok: true, products: db.marketProducts });
  });

  app.post('/api/market/products', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const title = String(req.body?.title || '').trim().slice(0, 120);
    const price = Number(req.body?.ejemma_price || 0);
    if (!title || !Number.isFinite(price) || price <= 0) {
      res.status(400).json({ error: 'Valid product title and price required.' });
      return;
    }
    const item: MarketProduct = {
      id: `mkt-${Date.now()}`,
      title,
      category: String(req.body?.category || 'Electronics'),
      description: String(req.body?.description || '').slice(0, 1000),
      ejemma_price: price,
      discount_pct: 0,
      flash_deal: false,
      stock: 15,
      ship_regions: String(req.body?.ship_regions || 'Africa & Worldwide'),
      image_url: String(req.body?.image_url || '/assets/images/trade_smart_earbuds_1795887541425.png'),
      seller_id: uid,
      seller_name: displayName(uid),
      seller_avatar: prof.avatar_url,
      created_at: new Date().toISOString(),
    };
    db.marketProducts.unshift(item);
    saveDatabase();
    res.json({ ok: true, product: item });
  });

  app.patch('/api/market/products/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const item = db.marketProducts.find((p) => p.id === req.params.id);
    if (!item) {
      res.status(404).json({ error: 'Listing not found.' });
      return;
    }
    if (item.seller_id !== uid && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Only seller can update listing.' });
      return;
    }
    const b = req.body || {};
    if (typeof b.title === 'string' && b.title.trim()) item.title = b.title.trim().slice(0, 120);
    if (typeof b.category === 'string') item.category = b.category;
    if (typeof b.description === 'string') item.description = b.description.slice(0, 1000);
    if (typeof b.ship_regions === 'string') item.ship_regions = b.ship_regions;
    if (typeof b.image_url === 'string' && b.image_url) item.image_url = b.image_url;
    if (b.ejemma_price !== undefined && Number(b.ejemma_price) > 0) item.ejemma_price = Number(b.ejemma_price);
    if (b.stock !== undefined && Number(b.stock) >= 0) item.stock = Number(b.stock);
    if (typeof b.status === 'string') (item as any).status = b.status;
    saveDatabase();
    res.json({ ok: true, product: item });
  });

  app.delete('/api/market/products/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const idx = db.marketProducts.findIndex((p) => p.id === req.params.id);
    if (idx < 0) {
      res.status(404).json({ error: 'Listing not found.' });
      return;
    }
    if (db.marketProducts[idx].seller_id !== uid && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Only seller can delete listing.' });
      return;
    }
    db.marketProducts.splice(idx, 1);
    saveDatabase();
    res.json({ ok: true });
  });

  app.get('/api/market/orders', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const orders = db.marketOrders
      .filter((o) => o.buyer_id === uid || (o.seller_ids || []).includes(uid))
      .map((o) => ({
        ...o,
        my_role: o.buyer_id === uid ? 'buyer' : 'seller',
      }));
    res.json({ ok: true, orders });
  });

  app.post('/api/market/orders', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const prof = getProfile(uid);
    const rawItems = Array.isArray(req.body?.items) ? req.body.items : [];
    const shipping = String(req.body?.shipping_address || '').trim();
    const pref = String(req.body?.payout_preference || 'NGN');
    if (!rawItems.length || !shipping) {
      res.status(400).json({ error: 'Cart items and delivery address required.' });
      return;
    }
    let total = 0;
    const resolved: MarketOrder['items'] = [];
    const sellerIds = new Set<string>();
    for (const c of rawItems) {
      const p = db.marketProducts.find((x) => x.id === c.product_id);
      if (!p) continue;
      const qty = Math.max(1, Math.min(p.stock, Number(c.qty) || 1));
      const disc = p.flash_deal && p.discount_pct > 0 ? p.ejemma_price * (1 - p.discount_pct / 100) : p.ejemma_price;
      total += disc * qty;
      resolved.push({
        product_id: p.id,
        title: p.title,
        qty,
        unit_price: Number(disc.toFixed(2)),
        seller_id: p.seller_id,
      });
      if (p.seller_id) sellerIds.add(p.seller_id);
      p.stock = Math.max(0, p.stock - qty);
    }
    total = Number(total.toFixed(2));
    if (!resolved.length) {
      res.status(400).json({ error: 'No valid products found.' });
      return;
    }
    if ((prof.ej_balance || 0) < total) {
      res.status(400).json({ error: `Need ${total.toFixed(2)} EJEMMA in wallet.` });
      return;
    }
    prof.ej_balance = Number(((prof.ej_balance || 0) - total).toFixed(2));
    const order: MarketOrder = {
      id: `ORD-${Date.now().toString().slice(-6)}`,
      buyer_id: uid,
      seller_ids: Array.from(sellerIds),
      items: resolved,
      total_ejemma: total,
      shipping_address: shipping,
      payout_preference: pref,
      escrow_status: 'held',
      created_at: new Date().toISOString(),
    };
    db.marketOrders.unshift(order);
    db.walletTransactions.unshift({
      id: `tx-${Date.now()}`,
      user_id: uid,
      title: `Global Trade Escrow (${order.id})`,
      amount_ejemma: -total,
      payout_currency: pref,
      status: 'escrow_held',
      created_at: new Date().toISOString(),
    });
    for (const sid of sellerIds) {
      createNotification({
        to_user_id: sid,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: prof.avatar_url,
        type: 'market_order',
        title: `New Escrow Order ${order.id}`,
        content: `${displayName(uid)} placed a ${total.toFixed(2)} EJEMMA escrow order. Ship & mark dispatched.`,
      });
    }
    saveDatabase();
    res.json({ ok: true, order, balance: prof.ej_balance });
  });

  app.post('/api/market/orders/:id/ship', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const order = db.marketOrders.find((o) => o.id === req.params.id);
    if (!order) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }
    const isSeller = (order.seller_ids || []).includes(uid) || isAdminUser(req.authUser);
    if (!isSeller) {
      res.status(403).json({ error: 'Only the seller can mark this order shipped.' });
      return;
    }
    if (order.escrow_status !== 'held') {
      res.status(400).json({ error: `Order cannot be marked shipped from ${order.escrow_status} state.` });
      return;
    }
    order.escrow_status = 'shipped';
    order.tracking_note = String(req.body?.tracking_note || 'Dispatched via verified carrier').slice(0, 240);
    order.updated_at = new Date().toISOString();
    createNotification({
      to_user_id: order.buyer_id,
      actor_id: uid,
      actor_name: displayName(uid),
      actor_avatar: getProfile(uid).avatar_url,
      type: 'market_order',
      title: `Order ${order.id} Shipped 📦`,
      content: `${order.tracking_note}. Confirm delivery when received to release escrow.`,
    });
    saveDatabase();
    res.json({ ok: true, order });
  });

  app.post('/api/market/orders/:id/release', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const order = db.marketOrders.find((o) => o.id === req.params.id);
    if (!order) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }
    if (order.buyer_id !== uid && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Only the buyer can confirm delivery & release escrow.' });
      return;
    }
    if (order.escrow_status !== 'held' && order.escrow_status !== 'shipped') {
      res.status(400).json({ error: `Escrow already ${order.escrow_status}.` });
      return;
    }
    order.escrow_status = 'released';
    order.updated_at = new Date().toISOString();
    const payouts = new Map<string, number>();
    for (const it of order.items) {
      const sid = it.seller_id || db.marketProducts.find((p) => p.id === it.product_id)?.seller_id;
      if (sid) payouts.set(sid, (payouts.get(sid) || 0) + Number(it.unit_price || 0) * Number(it.qty || 1));
    }
    for (const [sid, amt] of payouts.entries()) {
      const sp = getProfile(sid);
      sp.ej_balance = Number(((sp.ej_balance || 0) + amt).toFixed(2));
      db.walletTransactions.unshift({
        id: `tx-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
        user_id: sid,
        title: `Escrow Released (${order.id})`,
        amount_ejemma: Number(amt.toFixed(2)),
        payout_currency: order.payout_preference,
        status: 'completed',
        created_at: new Date().toISOString(),
      });
      createNotification({
        to_user_id: sid,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'market_order',
        title: `Escrow Released for ${order.id} 💰`,
        content: `${amt.toFixed(2)} EJEMMA has been credited to your wallet.`,
      });
    }
    saveDatabase();
    res.json({ ok: true, order });
  });

  app.post('/api/market/orders/:id/dispute', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const order = db.marketOrders.find((o) => o.id === req.params.id);
    if (!order) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }
    if (order.buyer_id !== uid) {
      res.status(403).json({ error: 'Only the buyer can open a dispute.' });
      return;
    }
    if (order.escrow_status === 'released' || order.escrow_status === 'refunded') {
      res.status(400).json({ error: `Cannot dispute an already ${order.escrow_status} order.` });
      return;
    }
    order.escrow_status = 'disputed';
    order.dispute_reason = String(req.body?.reason || 'Item not received or not as described').slice(0, 400);
    order.updated_at = new Date().toISOString();
    const adminAcct = db.users.find((u) => isAdminUser(u));
    if (adminAcct) {
      createNotification({
        to_user_id: adminAcct.id,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'market_dispute',
        title: `Escrow Dispute Opened (${order.id})`,
        content: order.dispute_reason,
      });
    }
    saveDatabase();
    res.json({ ok: true, order });
  });

  app.patch('/api/market/orders/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const order = db.marketOrders.find((o) => o.id === req.params.id);
    if (!order) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }
    const isBuyer = order.buyer_id === uid;
    const isSeller = (order.seller_ids || []).includes(uid);
    if (!isBuyer && !isSeller && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Permission denied.' });
      return;
    }
    const nextStatus = String(req.body?.escrow_status || '');
    if (nextStatus === 'shipped' && (isSeller || isAdminUser(req.authUser))) {
      order.escrow_status = 'shipped';
    } else if (nextStatus === 'released' && (isBuyer || isAdminUser(req.authUser))) {
      order.escrow_status = 'released';
    } else if (nextStatus === 'disputed' && isBuyer) {
      order.escrow_status = 'disputed';
    } else if (nextStatus) {
      order.escrow_status = nextStatus;
    }
    order.updated_at = new Date().toISOString();
    saveDatabase();
    res.json({ ok: true, order });
  });

  app.get('/api/jobs', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const jobs = db.jobs
      .filter((j) => j.status !== 'removed')
      .map((j) => ({
        ...j,
        applicants_count: j.applicants.length,
        applied_by_me: j.applicants.some((a) => a.user_id === uid),
      }));
    res.json({ ok: true, jobs });
  });

  app.post('/api/jobs', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const { company, title, region, location, ejemma_salary, salary_period, description, remote } = req.body || {};
    if (!company || !title || !description || !Number(ejemma_salary)) {
      res.status(400).json({ error: 'Company, title, salary, and description required.' });
      return;
    }
    const job: JobListing = {
      id: `job-${Date.now()}`,
      company: String(company).slice(0, 80),
      title: String(title).slice(0, 120),
      region: region === 'africa' ? 'africa' : 'global',
      location: String(location || 'Remote').slice(0, 80),
      remote: remote !== false,
      ejemma_salary: Number(ejemma_salary),
      salary_period: String(salary_period || 'month'),
      description: String(description).slice(0, 2000),
      poster_id: uid,
      poster_name: displayName(uid),
      status: 'active',
      applicants: [],
      reports: [],
      created_at: new Date().toISOString(),
    };
    db.jobs.unshift(job);
    saveDatabase();
    res.json({ ok: true, job });
  });

  app.patch('/api/jobs/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const job = db.jobs.find((j) => j.id === req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job not found.' });
      return;
    }
    if (job.poster_id !== uid && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Only job poster can edit.' });
      return;
    }
    const b = req.body || {};
    if (typeof b.company === 'string' && b.company.trim()) job.company = b.company.trim().slice(0, 80);
    if (typeof b.title === 'string' && b.title.trim()) job.title = b.title.trim().slice(0, 120);
    if (typeof b.location === 'string') job.location = b.location.slice(0, 80);
    if (typeof b.description === 'string') job.description = b.description.slice(0, 2000);
    if (b.ejemma_salary !== undefined && Number(b.ejemma_salary) > 0) job.ejemma_salary = Number(b.ejemma_salary);
    if (typeof b.status === 'string') job.status = b.status === 'removed' ? 'removed' : 'active';
    saveDatabase();
    res.json({ ok: true, job });
  });

  app.delete('/api/jobs/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const idx = db.jobs.findIndex((j) => j.id === req.params.id);
    if (idx < 0) {
      res.status(404).json({ error: 'Job not found.' });
      return;
    }
    if (db.jobs[idx].poster_id !== uid && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Only job poster can delete.' });
      return;
    }
    db.jobs.splice(idx, 1);
    saveDatabase();
    res.json({ ok: true });
  });

  app.get('/api/jobs/:id/applications', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const job = db.jobs.find((j) => j.id === req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job not found.' });
      return;
    }
    if (job.poster_id !== uid && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Only job poster can view applicants.' });
      return;
    }
    const applications = (job.applicants || []).map((a, idx) => {
      const prof = getProfile(a.user_id);
      return {
        id: (a as any).id || `app-${idx}-${a.user_id}`,
        applicant_id: a.user_id,
        applicant_name: displayName(a.user_id),
        applicant_avatar: prof.avatar_url,
        note: a.note,
        portfolio: a.link,
        status: (a as any).status || 'pending',
        created_at: a.created_at,
      };
    });
    res.json({ ok: true, job, applications });
  });

  app.patch('/api/jobs/:id/applications/:appId', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const job = db.jobs.find((j) => j.id === req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job not found.' });
      return;
    }
    if (job.poster_id !== uid && !isAdminUser(req.authUser)) {
      res.status(403).json({ error: 'Only job poster can review applicants.' });
      return;
    }
    const appIdx = (job.applicants || []).findIndex((a, idx) => ((a as any).id || `app-${idx}-${a.user_id}`) === req.params.appId);
    if (appIdx >= 0) {
      (job.applicants[appIdx] as any).status = String(req.body?.status || 'shortlisted');
      saveDatabase();
    }
    res.json({ ok: true });
  });

  app.post('/api/jobs/:id/apply', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const job = db.jobs.find((j) => j.id === req.params.id);
    if (!job || job.status === 'removed') {
      res.status(404).json({ error: 'Job not found.' });
      return;
    }
    if (!job.applicants.some((a) => a.user_id === uid)) {
      job.applicants.push({
        user_id: uid,
        note: String(req.body?.note || '').slice(0, 1000),
        link: String(req.body?.portfolio || req.body?.portfolio_link || '').slice(0, 500),
        created_at: new Date().toISOString(),
      });
      createNotification({
        to_user_id: job.poster_id,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'job_apply',
        title: `New Applicant for ${job.title}`,
        content: `${displayName(uid)} applied via Scam-Free Escrow Shield`,
      });
      saveDatabase();
    }
    res.json({ ok: true });
  });

  app.post('/api/jobs/:id/report', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const job = db.jobs.find((j) => j.id === req.params.id);
    if (job) {
      job.reports.push({
        user_id: uid,
        reason: String(req.body?.reason || 'Suspicious listing'),
        created_at: new Date().toISOString(),
      });
      const adminAcct = db.users.find((u) => isAdminUser(u));
      if (adminAcct) {
        createNotification({
          to_user_id: adminAcct.id,
          actor_id: uid,
          actor_name: displayName(uid),
          actor_avatar: getProfile(uid).avatar_url,
          type: 'job_report',
          title: `Reported Job: ${job.title}`,
          content: String(req.body?.reason || 'Suspicious listing'),
        });
      }
      saveDatabase();
    }
    res.json({ ok: true, flagged: Boolean(job && job.reports.length >= 2) });
  });

  // --- WEBRTC LIVE & VOICE/VIDEO CALL ROOM SIGNALING ---
  interface RtcSignalEvent {
    id: string;
    from: string;
    fromName: string;
    kind: 'offer' | 'answer' | 'ice' | 'leave';
    payload: unknown;
    createdAt: number;
  }
  interface RtcRoom {
    id: string;
    hostId: string;
    hostName: string;
    mode: 'audio' | 'video' | 'live';
    title: string;
    signals: RtcSignalEvent[];
    createdAt: number;
  }
  const rtcRooms = new Map<string, RtcRoom>();

  app.post('/api/social/rtc/rooms', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const mode = req.body?.mode === 'audio' ? 'audio' : req.body?.mode === 'live' ? 'live' : 'video';
    const title = String(req.body?.title || `${displayName(uid)} — Moon ${mode === 'live' ? 'Live' : 'Call'}`).slice(0, 90);
    const id = `room-${crypto.randomBytes(4).toString('hex')}`;
    const room: RtcRoom = {
      id,
      hostId: uid,
      hostName: displayName(uid),
      mode,
      title,
      signals: [],
      createdAt: Date.now(),
    };
    rtcRooms.set(id, room);
    if (rtcRooms.size > 100) {
      const oldestKey = rtcRooms.keys().next().value;
      if (oldestKey) rtcRooms.delete(oldestKey);
    }
    res.json({ ok: true, room: { id: room.id, hostId: room.hostId, hostName: room.hostName, mode: room.mode, title: room.title } });
  });

  app.get('/api/social/rtc/rooms/:roomId', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const room = rtcRooms.get(String(req.params.roomId || ''));
    if (!room) {
      res.status(404).json({ error: 'Call/Live room not found or ended.' });
      return;
    }
    const since = Number(req.query.since || 0);
    const signals = room.signals.filter((s) => s.from !== uid && s.createdAt > since);
    res.json({
      ok: true,
      room: { id: room.id, hostId: room.hostId, hostName: room.hostName, mode: room.mode, title: room.title },
      signals,
    });
  });

  app.post('/api/social/rtc/rooms/:roomId/signal', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const room = rtcRooms.get(String(req.params.roomId || ''));
    if (!room) {
      res.status(404).json({ error: 'Call/Live room not found or ended.' });
      return;
    }
    const kind = String(req.body?.kind || 'offer') as RtcSignalEvent['kind'];
    if (!['offer', 'answer', 'ice', 'leave'].includes(kind)) {
      res.status(400).json({ error: 'Invalid signal kind.' });
      return;
    }
    room.signals.push({
      id: `sig-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      from: uid,
      fromName: displayName(uid),
      kind,
      payload: req.body?.payload ?? null,
      createdAt: Date.now(),
    });
    if (room.signals.length > 80) room.signals.splice(0, room.signals.length - 80);
    res.json({ ok: true });
  });

  const parseJwkSafe = (raw: unknown): Record<string, unknown> | null => {
    if (!raw) return null;
    if (typeof raw === 'object' && !Array.isArray(raw)) {
      const obj = raw as Record<string, unknown>;
      return obj.kty ? obj : null;
    }
    if (typeof raw === 'string') {
      try {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        return parsed && typeof parsed === 'object' && parsed.kty ? parsed : null;
      } catch {
        return null;
      }
    }
    return null;
  };

  // --- FULL-FEATURED MESSENGER + OPTIONAL MUTUAL E2EE + GROUP CHAT + MOONIE VERSE + WEBSOCKET SYNC ---
  const isUserBlocked = (a: string, b: string): boolean => {
    const aBlocks = db.userBlocks[a] || [];
    const bBlocks = db.userBlocks[b] || [];
    return aBlocks.includes(b) || bBlocks.includes(a);
  };

  app.get('/api/social/chat/blocks', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    res.json({ ok: true, blockedIds: db.userBlocks[uid] || [] });
  });

  app.post('/api/social/chat/block', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const targetId = String(req.body?.targetUserId || '').trim();
    const block = req.body?.block !== false;
    if (!targetId || targetId === uid) {
      res.status(400).json({ error: 'Valid target user required.' });
      return;
    }
    const list = new Set(db.userBlocks[uid] || []);
    if (block) list.add(targetId);
    else list.delete(targetId);
    db.userBlocks[uid] = Array.from(list);
    saveDatabase();
    res.json({ ok: true, blockedIds: db.userBlocks[uid] });
  });

  app.post('/api/social/chat/keys', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const jwkObj = parseJwkSafe(req.body?.publicJwk);
    const rawStr = jwkObj ? JSON.stringify(jwkObj) : String(req.body?.publicKey || '');
    if (rawStr) {
      db.chatKeys[uid] = rawStr;
      saveDatabase();
    }
    res.json({ ok: true, publicJwk: jwkObj });
  });

  app.get('/api/social/chat/keys/:uid', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const raw = db.chatKeys[req.params.uid] || '';
    const publicJwk = parseJwkSafe(raw);
    const peer = db.profiles[req.params.uid] || null;
    res.json({
      ok: true,
      publicJwk,
      publicKey: raw,
      online: realtimeHub.isUserOnline(req.params.uid),
      profile: peer,
    });
  });

  app.get('/api/social/chat/conversations', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const myBlocks = new Set(db.userBlocks[uid] || []);
    const myConvs = db.conversations
      .filter((c) => c.participants.includes(uid))
      .map((c) => {
        const isGroup = Boolean(c.is_group || c.participants.length > 2);
        const peerId = isGroup ? uid : c.participants.find((id) => id !== uid) || uid;
        const peer = getProfile(peerId);
        const convMsgs = db.chatMessages.filter((m) => m.conversation_id === c.id);
        const latestMsg = convMsgs.length ? convMsgs[convMsgs.length - 1] : null;
        const unreadCount = convMsgs.filter((m) => m.sender_id !== uid && !(m.read_by || []).includes(uid)).length;
        const memberNames = c.participants.map((id) => displayName(id));
        return {
          ...c,
          is_group: isGroup,
          theme: c.theme || '#7025E8',
          wallpaper: c.wallpaper || 'moon-cosmic',
          e2ee_enabled: Boolean(c.e2ee_enabled),
          e2ee_requested_by: c.e2ee_requested_by || null,
          e2ee_agreed_by: c.e2ee_agreed_by || [],
          unread_count: unreadCount,
          last_message: latestMsg,
          last_message_at: latestMsg?.created_at || c.updated_at,
          last_preview_hint: latestMsg
            ? latestMsg.e2ee || latestMsg.ciphertext
              ? '🔒 End-to-End Encrypted'
              : (latestMsg.text || (latestMsg.media_url ? '📎 Media attachment' : '')).slice(0, 90)
            : c.e2ee_enabled
            ? '🔒 End-to-End Encrypted'
            : 'Tap to start chatting',
          peer_id: isGroup ? c.id : peer.id,
          peer_name: isGroup ? c.name || memberNames.slice(0, 3).join(', ') : `${peer.first_name} ${peer.last_name}`.trim(),
          peer_avatar: isGroup ? '/pwa-192x192.png' : peer.avatar_url,
          peer_online: isGroup ? c.participants.some((p) => p !== uid && realtimeHub.isUserOnline(p)) : realtimeHub.isUserOnline(peer.id),
          peer_blocked: !isGroup && myBlocks.has(peer.id),
          peer_public_jwk: isGroup ? null : parseJwkSafe(db.chatKeys[peer.id]),
          is_friend: isGroup ? true : areFriends(uid, peer.id),
          participant_profiles: c.participants.map((pid) => {
            const pr = getProfile(pid);
            return {
              id: pid,
              name: `${pr.first_name} ${pr.last_name}`.trim(),
              avatar_url: pr.avatar_url,
              online: realtimeHub.isUserOnline(pid),
            };
          }),
        };
      })
      .sort((a, b) => Date.parse(b.last_message_at || b.updated_at || '') - Date.parse(a.last_message_at || a.updated_at || ''));
    res.json({ ok: true, conversations: myConvs, onlineUserIds: realtimeHub.getOnlineUserIds() });
  });

  // Message anyone (without mandatory friendship restriction), respecting blocks
  const handleStartChat = (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const peerId = String(req.body?.peerUserId || req.body?.peerId || req.body?.targetUserId || '').trim();
    if (!peerId || !db.profiles[peerId]) {
      res.status(400).json({ error: 'Valid recipient required.' });
      return;
    }
    if (isUserBlocked(uid, peerId)) {
      res.status(403).json({ error: 'Messaging unavailable due to block settings between these accounts.' });
      return;
    }
    let conv = db.conversations.find(
      (c) => !c.is_group && c.participants.length === 2 && c.participants.includes(uid) && c.participants.includes(peerId)
    );
    if (!conv) {
      conv = {
        id: `conv-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
        is_group: false,
        created_by: uid,
        participants: [uid, peerId],
        theme: '#7025E8',
        wallpaper: 'moon-cosmic',
        e2ee_enabled: false,
        e2ee_requested_by: null,
        e2ee_agreed_by: [],
        updated_at: new Date().toISOString(),
        last_message: '',
      };
      db.conversations.unshift(conv);
      saveDatabase();
    }
    const peer = getProfile(peerId);
    res.json({
      ok: true,
      conversation: {
        ...conv,
        peer_id: peer.id,
        peer_name: `${peer.first_name} ${peer.last_name}`.trim(),
        peer_avatar: peer.avatar_url,
        peer_online: realtimeHub.isUserOnline(peer.id),
        peer_public_jwk: parseJwkSafe(db.chatKeys[peer.id]),
      },
    });
  };
  app.post('/api/social/chat/conversations/start', requireAuth, handleStartChat);
  app.post('/api/social/chat/start', requireAuth, handleStartChat);

  // Group Chat Creator
  app.post('/api/social/chat/groups', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const name = String(req.body?.name || '').trim().slice(0, 80);
    const rawIds = Array.isArray(req.body?.participantIds) ? (req.body.participantIds as string[]) : [];
    const cleanSet = new Set<string>([uid]);
    for (const id of rawIds) {
      const pid = String(id || '').trim();
      if (pid && db.profiles[pid] && !isUserBlocked(uid, pid)) cleanSet.add(pid);
    }
    if (!name || cleanSet.size < 2) {
      res.status(400).json({ error: 'Group name and at least 1 other unblocked participant required.' });
      return;
    }
    const conv: ConversationRecord = {
      id: `grpchat-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      name,
      is_group: true,
      created_by: uid,
      participants: Array.from(cleanSet),
      theme: String(req.body?.theme || '#7025E8'),
      wallpaper: String(req.body?.wallpaper || 'moon-cosmic'),
      e2ee_enabled: false,
      e2ee_requested_by: null,
      e2ee_agreed_by: [],
      updated_at: new Date().toISOString(),
      last_message: `${displayName(uid)} created group "${name}"`,
    };
    db.conversations.unshift(conv);
    saveDatabase();
    realtimeHub.pushToUsers(conv.participants, 'chat:group_created', { conversation: conv }, uid);
    res.json({ ok: true, conversation: conv });
  });

  // Conversation Customization & Optional Mutual End-to-End Encryption Agreement
  app.patch('/api/social/chat/conversations/:id/settings', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const conv = db.conversations.find((c) => c.id === req.params.id && c.participants.includes(uid));
    if (!conv) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }
    const b = req.body || {};
    const allowedThemes = ['#FFD700', '#7025E8', '#FF168F', '#145BFF'];
    if (typeof b.theme === 'string' && allowedThemes.includes(b.theme)) {
      conv.theme = b.theme;
    }
    if (typeof b.wallpaper === 'string' && b.wallpaper.trim()) {
      conv.wallpaper = b.wallpaper.trim().slice(0, 60);
    }
    if (typeof b.profile_effect === 'string') {
      conv.profile_effect = b.profile_effect.trim().slice(0, 40);
    }
    if (typeof b.name === 'string' && conv.is_group && b.name.trim()) {
      conv.name = b.name.trim().slice(0, 80);
    }

    const e2eeAction = String(b.e2ee_action || '').toLowerCase();
    if (e2eeAction === 'request' || e2eeAction === 'agree') {
      const agreed = new Set(conv.e2ee_agreed_by || []);
      agreed.add(uid);
      conv.e2ee_agreed_by = Array.from(agreed);
      if (!conv.e2ee_requested_by) conv.e2ee_requested_by = uid;
      // Optional E2EE activates when all participants (for 1:1, both participants) agree!
      const allAgreed = conv.participants.every((pid) => agreed.has(pid));
      conv.e2ee_enabled = allAgreed;
    } else if (e2eeAction === 'disable' || e2eeAction === 'decline') {
      conv.e2ee_enabled = false;
      conv.e2ee_requested_by = null;
      conv.e2ee_agreed_by = [];
    }

    conv.updated_at = new Date().toISOString();
    saveDatabase();
    realtimeHub.pushToUsers(conv.participants, 'chat:settings', {
      conversationId: conv.id,
      theme: conv.theme,
      wallpaper: conv.wallpaper,
      profile_effect: conv.profile_effect,
      e2ee_enabled: conv.e2ee_enabled,
      e2ee_requested_by: conv.e2ee_requested_by,
      e2ee_agreed_by: conv.e2ee_agreed_by,
    });
    res.json({ ok: true, conversation: conv });
  });

  app.get('/api/social/chat/conversations/:id/messages', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const conv = db.conversations.find((c) => c.id === req.params.id && c.participants.includes(uid));
    if (!conv) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }
    const peerId = conv.participants.find((id) => id !== uid) || uid;
    const messages = db.chatMessages.filter((m) => m.conversation_id === conv.id);
    // Mark incoming messages as delivered
    let dirty = false;
    for (const m of messages) {
      if (m.sender_id !== uid) {
        m.delivered_to = m.delivered_to || [];
        if (!m.delivered_to.includes(uid)) {
          m.delivered_to.push(uid);
          dirty = true;
        }
      }
    }
    if (dirty) saveDatabase();
    res.json({
      ok: true,
      conversation: conv,
      messages,
      peer_online: !conv.is_group ? realtimeHub.isUserOnline(peerId) : conv.participants.some((p) => p !== uid && realtimeHub.isUserOnline(p)),
      peer_public_jwk: !conv.is_group ? parseJwkSafe(db.chatKeys[peerId]) : null,
      space: db.moonieSpaces[conv.id] || null,
    });
  });

  app.post('/api/social/chat/conversations/:id/read', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const conv = db.conversations.find((c) => c.id === req.params.id && c.participants.includes(uid));
    if (!conv) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }
    let updatedIds: string[] = [];
    for (const m of db.chatMessages) {
      if (m.conversation_id === conv.id && m.sender_id !== uid) {
        m.read_by = m.read_by || [];
        if (!m.read_by.includes(uid)) {
          m.read_by.push(uid);
          updatedIds.push(m.id);
        }
      }
    }
    if (updatedIds.length) {
      saveDatabase();
      realtimeHub.pushToUsers(conv.participants, 'message:read', {
        conversationId: conv.id,
        readerId: uid,
        messageIds: updatedIds,
      }, uid);
    }
    res.json({ ok: true, readCount: updatedIds.length });
  });

  app.post('/api/social/chat/conversations/:id/messages', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const conv = db.conversations.find((c) => c.id === req.params.id && c.participants.includes(uid));
    if (!conv) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }

    // Block enforcement
    if (!conv.is_group) {
      const peerId = conv.participants.find((id) => id !== uid);
      if (peerId && isUserBlocked(uid, peerId)) {
        res.status(403).json({ error: 'Cannot send message: blocked contact.' });
        return;
      }
    }

    // Anti-spam throttling (max 25 messages per 30 seconds)
    const now = Date.now();
    const recent = (msgRateTracker.get(uid) || []).filter((ts) => now - ts < 30000);
    if (recent.length >= 25) {
      securityAi.analyzeSecurityEvent({
        userId: uid,
        ip: req.ip,
        eventType: 'chat_spam_burst',
        targetId: conv.id,
      });
      res.status(429).json({ error: 'Sending too fast — brief anti-spam cooldown active.' });
      return;
    }
    recent.push(now);
    msgRateTracker.set(uid, recent);

    const text = String(req.body?.text || '').trim().slice(0, 4000);
    const ciphertext = typeof req.body?.ciphertext === 'string' ? req.body.ciphertext : undefined;
    const media_url = typeof req.body?.media_url === 'string' ? req.body.media_url.slice(0, 2000) : undefined;
    const isE2ee = Boolean(req.body?.e2ee || ciphertext);

    if (!text && !ciphertext && !media_url) {
      res.status(400).json({ error: 'Message content or media required.' });
      return;
    }

    // PRIVACY GUARANTEE: Only scan non-E2EE standard messages! Never scan E2EE messages.
    if (!isE2ee && text) {
      securityAi.analyzeSecurityEvent({
        userId: uid,
        ip: req.ip,
        eventType: 'chat_message',
        text,
        targetId: conv.id,
        isE2ee: false,
      });
    }

    const senderPub = parseJwkSafe(req.body?.sender_pub) || undefined;
    const msg: ChatMessageRecord = {
      id: `msg-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      conversation_id: conv.id,
      sender_id: uid,
      sender_name: displayName(uid),
      text: ciphertext ? '' : text,
      e2ee: isE2ee,
      ciphertext,
      iv: typeof req.body?.iv === 'string' ? req.body.iv : undefined,
      sender_pub: senderPub,
      alg: typeof req.body?.alg === 'string' ? req.body.alg : undefined,
      reply_to_id: typeof req.body?.reply_to_id === 'string' ? req.body.reply_to_id : null,
      reply_preview: !isE2ee && typeof req.body?.reply_preview === 'string' ? req.body.reply_preview.slice(0, 140) : undefined,
      forwarded_from_id: typeof req.body?.forwarded_from_id === 'string' ? req.body.forwarded_from_id : null,
      reactions: {},
      super_reaction: typeof req.body?.super_reaction === 'string' ? req.body.super_reaction.slice(0, 40) : undefined,
      media_url,
      media_type: typeof req.body?.media_type === 'string' ? req.body.media_type : undefined,
      file_name: typeof req.body?.file_name === 'string' ? req.body.file_name.slice(0, 140) : undefined,
      delivered_to: [uid],
      read_by: [uid],
      created_at: new Date().toISOString(),
    };
    db.chatMessages.push(msg);
    conv.last_message = isE2ee ? '🔒 Encrypted message' : text ? text.slice(0, 90) : '📎 Media attachment';
    conv.updated_at = msg.created_at;

    for (const pid of conv.participants) {
      if (pid === uid) continue;
      if (realtimeHub.isUserOnline(pid)) msg.delivered_to!.push(pid);
      createNotification({
        to_user_id: pid,
        actor_id: uid,
        actor_name: displayName(uid),
        actor_avatar: getProfile(uid).avatar_url,
        type: 'message',
        title: conv.is_group ? `${conv.name}: ${displayName(uid)}` : `Message from ${displayName(uid)}`,
        content: isE2ee ? '🔒 Sent an encrypted message' : (text || '📎 Sent an attachment').slice(0, 90),
        conversation_id: conv.id,
      });
    }
    saveDatabase();
    realtimeHub.pushToUsers(conv.participants, 'message:new', { conversationId: conv.id, message: msg });
    res.json({ ok: true, message: msg });
  });

  app.post('/api/social/chat/messages/:msgId/react', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const msg = db.chatMessages.find((m) => m.id === req.params.msgId);
    if (!msg) {
      res.status(404).json({ error: 'Message not found.' });
      return;
    }
    const conv = db.conversations.find((c) => c.id === msg.conversation_id && c.participants.includes(uid));
    if (!conv) {
      res.status(403).json({ error: 'Not a participant of this conversation.' });
      return;
    }
    const reaction = String(req.body?.reaction || '🌙').slice(0, 40);
    msg.reactions = msg.reactions || {};
    if (msg.reactions[uid] === reaction) {
      delete msg.reactions[uid];
    } else {
      msg.reactions[uid] = reaction;
    }
    if (req.body?.isSuper) {
      msg.super_reaction = reaction;
    }
    saveDatabase();
    realtimeHub.pushToUsers(conv.participants, 'message:reaction', {
      conversationId: conv.id,
      messageId: msg.id,
      userId: uid,
      reactions: msg.reactions,
      super_reaction: msg.super_reaction,
    });
    res.json({ ok: true, reactions: msg.reactions, super_reaction: msg.super_reaction });
  });

  app.post('/api/social/chat/messages/:msgId/forward', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const src = db.chatMessages.find((m) => m.id === req.params.msgId);
    const targetConvId = String(req.body?.targetConversationId || '');
    if (!src) {
      res.status(404).json({ error: 'Source message not found.' });
      return;
    }
    const srcConv = db.conversations.find((c) => c.id === src.conversation_id && c.participants.includes(uid));
    const dstConv = db.conversations.find((c) => c.id === targetConvId && c.participants.includes(uid));
    if (!srcConv || !dstConv) {
      res.status(403).json({ error: 'Invalid source or destination conversation.' });
      return;
    }
    const fwdText = String(req.body?.overrideText || src.text || '').trim();
    if (!fwdText && !src.media_url) {
      res.status(400).json({ error: 'End-to-end encrypted ciphertexts must supply re-encrypted or plaintext forwarding text.' });
      return;
    }
    const fwd: ChatMessageRecord = {
      id: `msg-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      conversation_id: dstConv.id,
      sender_id: uid,
      sender_name: displayName(uid),
      text: fwdText,
      e2ee: false,
      forwarded_from_id: src.id,
      media_url: src.media_url,
      media_type: src.media_type,
      file_name: src.file_name,
      delivered_to: [uid],
      read_by: [uid],
      created_at: new Date().toISOString(),
    };
    db.chatMessages.push(fwd);
    dstConv.last_message = `↪ Forwarded: ${fwdText.slice(0, 75) || 'Media'}`;
    dstConv.updated_at = fwd.created_at;
    saveDatabase();
    realtimeHub.pushToUsers(dstConv.participants, 'message:new', { conversationId: dstConv.id, message: fwd });
    res.json({ ok: true, message: fwd });
  });

  // MOONIE VERSE INTERACTIVE DIGITAL SPACE IN MESSENGER
  app.get('/api/social/chat/moonie-verse/:conversationId', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const conv = db.conversations.find((c) => c.id === req.params.conversationId && c.participants.includes(uid));
    if (!conv) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }
    let space = db.moonieSpaces[conv.id];
    if (!space) {
      space = {
        id: `space-${conv.id}`,
        conversation_id: conv.id,
        room_theme: 'Cosmic Purple Lounge',
        music_vibe: 'Afrobeats Moon Lo-Fi',
        status_banner: 'Welcome to our Moonie Verse Space ✨',
        avatars: {},
        activities: [],
        updated_at: new Date().toISOString(),
      };
      db.moonieSpaces[conv.id] = space;
      saveDatabase();
    }
    res.json({ ok: true, space });
  });

  app.post('/api/social/chat/moonie-verse/:conversationId', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const conv = db.conversations.find((c) => c.id === req.params.conversationId && c.participants.includes(uid));
    if (!conv) {
      res.status(404).json({ error: 'Conversation not found.' });
      return;
    }
    let space = db.moonieSpaces[conv.id];
    if (!space) {
      space = {
        id: `space-${conv.id}`,
        conversation_id: conv.id,
        room_theme: 'Cosmic Purple Lounge',
        music_vibe: 'Afrobeats Moon Lo-Fi',
        status_banner: 'Welcome to our Moonie Verse Space ✨',
        avatars: {},
        activities: [],
        updated_at: new Date().toISOString(),
      };
      db.moonieSpaces[conv.id] = space;
    }
    const b = req.body || {};
    if (typeof b.room_theme === 'string') space.room_theme = b.room_theme.slice(0, 60);
    if (typeof b.music_vibe === 'string') space.music_vibe = b.music_vibe.slice(0, 80);
    if (typeof b.status_banner === 'string') space.status_banner = b.status_banner.slice(0, 120);
    if (b.mood || b.aura) {
      space.avatars[uid] = {
        mood: String(b.mood || '🌙 Vibing').slice(0, 40),
        aura: String(b.aura || '#7025E8').slice(0, 20),
        updated_at: new Date().toISOString(),
      };
    }
    if (b.activity_label) {
      space.activities.unshift({
        id: `act-${Date.now()}`,
        user_id: uid,
        user_name: displayName(uid),
        kind: (['sticker', 'poll', 'vibe'].includes(b.activity_kind) ? b.activity_kind : 'vibe'),
        label: String(b.activity_label).slice(0, 120),
        created_at: new Date().toISOString(),
      });
      if (space.activities.length > 30) space.activities.length = 30;
    }
    space.updated_at = new Date().toISOString();
    saveDatabase();
    realtimeHub.pushToUsers(conv.participants, 'moonie:space_update', {
      conversationId: conv.id,
      space,
    });
    res.json({ ok: true, space });
  });

  // --- GEMINI AI ROUTES (REAL SERVER-SIDE @google/genai, NO FAKE FALLBACK) ---
  const GEMINI_MODEL = String(process.env.GEMINI_MODEL || 'gemini-2.5-flash').trim();

  app.get('/api/ai/health', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    const geminiReady = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY');
    res.json({
      ok: true,
      gemini_configured: geminiReady,
      model: GEMINI_MODEL,
      supabase_url: SUPABASE_URL,
      paystack_configured: Boolean(process.env.PAYSTACK_SECRET_KEY),
      flutterwave_configured: Boolean(process.env.FLUTTERWAVE_SECRET_KEY),
      stripe_configured: Boolean(process.env.STRIPE_SECRET_KEY),
    });
  });

  app.get('/api/ai/history', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    res.json({ ok: true, history: db.aiHistory.filter((h) => h.user_id === uid).slice(-40) });
  });

  app.post('/api/ai/moderate', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    // STRICT E2EE PRIVACY: Never inspect end-to-end encrypted payloads
    if (req.body?.isE2ee === true || req.body?.e2ee === true) {
      res.json({
        ok: true,
        safe: true,
        blocked: false,
        skippedReason: 'End-to-end encrypted payload is client-only and inaccessible to AI.',
      });
      return;
    }
    const raw = String(req.body?.text || '');
    const text = raw.toLowerCase();
    const blocked = /(advance fee|send registration fee|western union fee|scam wire|send seed phrase)/i.test(text);
    if (blocked || raw.trim()) {
      securityAi.analyzeSecurityEvent({
        userId: req.authUser!.id,
        ip: req.ip,
        eventType: `moderate_${String(req.body?.targetType || 'content')}`,
        text: raw,
        isE2ee: false,
      });
    }
    res.json({
      ok: true,
      safe: !blocked,
      blocked,
      error: blocked ? 'Blocked by META-MOON SW AI Guard.' : undefined,
      reason: blocked ? 'Flagged upfront-fee scam wording.' : 'Clean',
    });
  });

  app.post('/api/ai/chat', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const uid = req.authUser!.id;
    const mode = String(req.body?.mode || 'chat');
    const message = String(req.body?.message || '').trim().slice(0, 4000);
    if (!message) {
      res.status(400).json({ error: 'Prompt message is required.' });
      return;
    }

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
      res.status(503).json({
        error: 'GEMINI_API_KEY is not configured on the server. Add GEMINI_API_KEY in AI Studio Secrets.',
      });
      return;
    }

    const systemGuide: Record<string, string> = {
      post: 'Write ONE complete, lively, ready-to-publish META-MOON S.W feed post based on the user topic. Do NOT provide multiple numbered options or introductory preamble.',
      caption: 'Return exactly 3 distinct, ready-to-use captions formatted strictly as lines starting with 1., 2., and 3., with zero introductory text and zero closing chatter.',
      story: 'Suggest 3 short creative Story ideas with camera angles, effects, and voiceover hooks.',
      reply: 'Draft 1 warm, respectful reply the user can paste immediately.',
      bio: 'Write a crisp, punchy 1-2 line creator bio for a META-MOON S.W profile.',
      market: 'Write an honest, escrow-safe product listing description highlighting condition, specs, and shipping.',
      job: 'Write a scam-free Verified Jobs Board listing description (no upfront fees, clear deliverables).',
      monetize: 'Give practical actionable tips for growing views, engagements, and EJemma rewards on META-MOON S.W.',
      chat: 'You are META-MOON AI, a concise, helpful creator and commerce assistant for the META-MOON S.W platform.',
    };

    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });
      const prompt = `${systemGuide[mode] || systemGuide.chat}\n\nUser request: ${message}`;
      const response = await ai.models.generateContent({
        model: GEMINI_MODEL,
        contents: prompt,
      });
      const reply = String(response.text || '').trim();
      if (!reply) {
        res.status(502).json({ error: 'Gemini returned an empty response.' });
        return;
      }

      const nowIso = new Date().toISOString();
      db.aiHistory.push(
        { id: `ai-u-${Date.now()}`, user_id: uid, role: 'user', mode, content: message, created_at: nowIso },
        { id: `ai-a-${Date.now() + 1}`, user_id: uid, role: 'assistant', mode, content: reply, created_at: nowIso }
      );
      if (db.aiHistory.length > 300) db.aiHistory.splice(0, db.aiHistory.length - 300);
      saveDatabase();

      res.json({
        ok: true,
        source: 'gemini',
        model: GEMINI_MODEL,
        reply,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Gemini request failed';
      res.status(502).json({ error: `META-MOON AI error: ${msg}` });
    }
  });

  // OWNER-ONLY HTML SOURCE & ZIP PACKAGE EXPORTS (Strict Owner Server Enforcement)
  app.get('/api/export-html', requireOwner, (req: Request, res: Response) => {
    try {
      const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser;
      const cleanPath = IS_PROD
        ? path.resolve(__dirname, 'dist', 'index.html')
        : path.resolve(__dirname, 'index.html');
      const resolvedPath = fs.existsSync(cleanPath) ? cleanPath : path.resolve(__dirname, 'index.html');
      const html = fs.readFileSync(resolvedPath, 'utf8');
      if (authUser && securityAi?.recordAuditLog) {
        try {
          securityAi.recordAuditLog(authUser.id || 'owner', authUser.email || 'owner@metamoon.sw', 'export_html_source', 'source', 'index.html', 'Authorized owner download');
          saveDatabase();
        } catch (e) {
          console.error('Audit log error:', e);
        }
      }
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="META-MOON-SW.html"');
      res.setHeader('Cache-Control', 'no-store');
      res.send(html);
    } catch (err) {
      console.error('export-html error:', err);
      if (!res.headersSent) {
        res.status(500).json({ error: 'Export failed: ' + (err instanceof Error ? err.message : String(err)) });
      }
    }
  });

  const handleZipDownload = (zipFileName: string) => (req: Request, res: Response) => {
    try {
      const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser;
      const privatePath = path.resolve(__dirname, 'private-exports', zipFileName);
      const fallbackRootPath = path.resolve(__dirname, zipFileName);
      const releasesPath = path.resolve(__dirname, 'releases', zipFileName);
      const completeFallback = path.resolve(__dirname, 'releases', 'META-MOON-SW-COMPLETE.zip');

      const resolvedPath = fs.existsSync(privatePath)
        ? privatePath
        : fs.existsSync(fallbackRootPath)
        ? fallbackRootPath
        : fs.existsSync(releasesPath)
        ? releasesPath
        : fs.existsSync(completeFallback)
        ? completeFallback
        : '';

      if (resolvedPath && fs.existsSync(resolvedPath)) {
        if (authUser && securityAi?.recordAuditLog) {
          try {
            securityAi.recordAuditLog(authUser.id || 'owner', authUser.email || 'owner@metamoon.sw', 'export_zip_archive', 'archive', zipFileName, 'Authorized owner download');
            saveDatabase();
          } catch (e) {
            console.error('Audit log error:', e);
          }
        }
        res.setHeader('Content-Type', 'application/zip');
        res.setHeader('Content-Disposition', `attachment; filename="${zipFileName}"`);
        res.setHeader('Cache-Control', 'no-store');
        res.sendFile(resolvedPath, (err) => {
          if (err && !res.headersSent) {
            console.error('Error sending zip file:', err);
            res.status(500).json({ error: 'Failed to stream ZIP archive.' });
          }
        });
      } else {
        res.status(404).json({ error: `${zipFileName} not found.` });
      }
    } catch (err) {
      console.error('handleZipDownload error:', err);
      if (!res.headersSent) {
        res.status(500).json({ error: 'Download failed: ' + (err instanceof Error ? err.message : String(err)) });
      }
    }
  };
  app.get('/api/download-deployment-zip', requireOwner, handleZipDownload('META-MOON-SW-DEPLOYMENT.zip'));
  app.get('/api/download-project-zip', requireOwner, handleZipDownload('META-MOON-SW-COMPLETE-PROJECT.zip'));
  app.get('/api/download-complete-zip', requireOwner, handleZipDownload('META-MOON-SW-COMPLETE-PROJECT.zip'));
  app.get('/META-MOON-SW-DEPLOYMENT.zip', requireOwner, handleZipDownload('META-MOON-SW-DEPLOYMENT.zip'));
  app.get('/META-MOON-SW-COMPLETE-PROJECT.zip', requireOwner, handleZipDownload('META-MOON-SW-COMPLETE-PROJECT.zip'));

  // --- VITE / STATIC + SSR DYNAMIC SOCIAL LINK PREVIEW ---
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'custom',
    });

    app.use(vite.middlewares);

    app.get('*', async (req: Request, res: Response, next: NextFunction) => {
      if (req.originalUrl.startsWith('/api/')) {
        res.status(404).json({ error: 'API route not found.' });
        return;
      }
      try {
        const rawHtml = fs.readFileSync(path.resolve(__dirname, 'index.html'), 'utf8');
        const withOg = await injectDynamicHeadMetaAsync(rawHtml, req);
        const transformed = await vite.transformIndexHtml(req.originalUrl, withOg);
        res.status(200).set({ 'Content-Type': 'text/html; charset=utf-8' }).end(transformed);
      } catch (e) {
        next(e);
      }
    });
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    const prodHtmlPath = path.resolve(distDir, 'index.html');
    app.use(express.static(distDir, { index: false }));
    app.get('*', async (req: Request, res: Response) => {
      const rawHtml = fs.readFileSync(prodHtmlPath, 'utf8');
      const withOg = await injectDynamicHeadMetaAsync(rawHtml, req);
      res.status(200).set({ 'Content-Type': 'text/html; charset=utf-8' }).end(withOg);
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`META-MOON S.W server + WebSocket Hub listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
