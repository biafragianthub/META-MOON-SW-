import crypto from 'node:crypto';
import type { Express, Request, Response, NextFunction } from 'express';
import { isVerifiedOwnerAccount, type BasicAuthAccount } from './owners.ts';

export interface AdvertiserRecord {
  id: string;
  user_id: string;
  business_name: string;
  country: string;
  website: string;
  ad_wallet_ej: number;
  total_spent_ej: number;
  status: 'active' | 'paused' | 'suspended';
  created_at: string;
  updated_at: string;
}

export interface AdCampaignRecord {
  id: string;
  advertiser_id: string;
  user_id: string;
  business_name: string;
  title: string;
  placement: 'feed' | 'reels' | 'stories' | 'all';
  objective: 'views' | 'clicks' | 'engagement';
  headline: string;
  caption: string;
  cta_text: string;
  target_url: string;
  media_url: string;
  media_type: 'image' | 'video';
  daily_budget_ej: number;
  total_budget_ej: number;
  spent_ej: number;
  impressions: number;
  clicks: number;
  reports_count: number;
  target_country: string;
  target_category: string;
  status: 'pending_review' | 'active' | 'paused' | 'rejected' | 'ended';
  review_note?: string;
  created_at: string;
  updated_at: string;
}

export interface AdFundingIntentRecord {
  id: string;
  advertiser_id: string;
  user_id: string;
  amount_ej: number;
  payment_channel: string;
  reference: string;
  status: 'completed' | 'pending_verification' | 'failed';
  created_at: string;
}

export interface AdEnquiryRecord {
  id: string;
  business_name: string;
  contact_name: string;
  email: string;
  phone: string;
  country: string;
  budget_usd: number;
  campaign_goal: string;
  message: string;
  status: 'new' | 'contacted' | 'converted' | 'archived';
  created_at: string;
}

export type PaymentPurpose =
  | 'ads_funding'
  | 'market_checkout'
  | 'job_boost'
  | 'job_escrow'
  | 'wallet_topup';

export interface PaymentTransactionRecord {
  id: string;
  reference: string;
  user_id: string;
  provider: 'ejemma_wallet' | 'paystack' | 'flutterwave' | 'stripe' | 'bank_transfer';
  purpose: PaymentPurpose;
  amount_ej: number;
  currency: string;
  local_amount: number;
  status: 'pending' | 'pending_verification' | 'completed' | 'failed' | 'refunded';
  metadata: Record<string, unknown>;
  fulfilled: boolean;
  provider_response?: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface AdsPaymentStore {
  advertisers: AdvertiserRecord[];
  adCampaigns: AdCampaignRecord[];
  adFundingIntents: AdFundingIntentRecord[];
  adEnquiries: AdEnquiryRecord[];
  paymentTransactions: PaymentTransactionRecord[];
  profiles: Record<string, any>;
  walletTransactions: Array<any>;
  marketProducts: Array<any>;
  marketOrders: Array<any>;
  jobs: Array<any>;
  users: Array<BasicAuthAccount & Record<string, any>>;
}

export interface AdsPaymentDeps {
  db: AdsPaymentStore;
  saveDatabase: () => void;
  requireAuth: (req: Request, res: Response, next: NextFunction) => Promise<void>;
  requireOwner: (req: Request, res: Response, next: NextFunction) => Promise<void>;
  getProfile: (uid: string) => any;
  displayName: (uid: string) => string;
  createNotification: (n: any) => void;
  getServerFxRates: (force?: boolean) => Promise<{ rates: Record<string, number>; date: string; provider: string }>;
  onAuditLog: (actorId: string, actorEmail: string, action: string, targetType: string, targetId: string, details: string) => void;
  onSecurityCheck: (input: {
    userId?: string;
    ip?: string;
    eventType: string;
    text?: string;
    targetId?: string;
    amountEj?: number;
  }) => void;
  pushToOwners: (event: string, data: unknown) => void;
}

export const AD_CONFIG = {
  advertiser_rate_per_1000: 2.0,
  view_rate_per_1000: 0.1,
  withdrawal_minimum: 5.0,
  creator_share_pct: 55,
  platform_share_pct: 45,
  currency: 'EJEMMA',
  usd_peg: 1.0,
};

export function ensureAdsPaymentArrays(db: Partial<AdsPaymentStore>): void {
  if (!Array.isArray(db.advertisers)) db.advertisers = [];
  if (!Array.isArray(db.adCampaigns)) db.adCampaigns = [];
  if (!Array.isArray(db.adFundingIntents)) db.adFundingIntents = [];
  if (!Array.isArray(db.adEnquiries)) db.adEnquiries = [];
  if (!Array.isArray(db.paymentTransactions)) db.paymentTransactions = [];
}

function getOriginFromReq(req: Request): string {
  const appUrl = String(process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (appUrl && /^https?:\/\//i.test(appUrl) && appUrl !== 'MY_APP_URL') return appUrl;
  const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'http').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000').split(',')[0].trim();
  return `${proto}://${host}`;
}

export function registerAdsAndPaymentRoutes(app: Express, deps: AdsPaymentDeps): {
  fulfillPaymentTransaction: (txn: PaymentTransactionRecord, verifiedBy: string) => { ok: boolean; error?: string; result?: Record<string, unknown> };
} {
  const {
    db,
    saveDatabase,
    requireAuth,
    requireOwner,
    getProfile,
    displayName,
    createNotification,
    getServerFxRates,
    onAuditLog,
    onSecurityCheck,
    pushToOwners,
  } = deps;

  ensureAdsPaymentArrays(db);

  function notifyAllOwners(title: string, content: string, actorId: string, type = 'owner_alert') {
    for (const u of db.users) {
      if (isVerifiedOwnerAccount(u)) {
        createNotification({
          to_user_id: u.id,
          actor_id: actorId,
          actor_name: displayName(actorId),
          actor_avatar: getProfile(actorId).avatar_url || '/pwa-192x192.png',
          type,
          title,
          content,
        });
      }
    }
  }

  function fulfillPaymentTransaction(
    txn: PaymentTransactionRecord,
    verifiedBy: string
  ): { ok: boolean; error?: string; result?: Record<string, unknown> } {
    if (txn.fulfilled && txn.status === 'completed') {
      return { ok: true, result: { alreadyFulfilled: true, transaction: txn } };
    }
    const uid = txn.user_id;
    const prof = getProfile(uid);
    const meta = txn.metadata || {};

    if (txn.purpose === 'wallet_topup') {
      prof.ej_balance = Number(((prof.ej_balance || 0) + txn.amount_ej).toFixed(2));
      db.walletTransactions.unshift({
        id: `tx-${Date.now()}`,
        user_id: uid,
        title: `${txn.provider.toUpperCase()} Top-Up (${txn.reference})`,
        amount_ejemma: txn.amount_ej,
        payout_currency: txn.currency,
        status: 'completed',
        created_at: new Date().toISOString(),
      });
      txn.status = 'completed';
      txn.fulfilled = true;
      txn.updated_at = new Date().toISOString();
      saveDatabase();
      return { ok: true, result: { balance: prof.ej_balance, transaction: txn } };
    }

    if (txn.purpose === 'ads_funding') {
      let adv = db.advertisers.find((a) => a.user_id === uid);
      if (!adv) {
        adv = {
          id: `adv-${Date.now()}`,
          user_id: uid,
          business_name: displayName(uid) + ' Ads',
          country: prof.country || 'Nigeria',
          website: '',
          ad_wallet_ej: 0,
          total_spent_ej: 0,
          status: 'active',
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        };
        db.advertisers.unshift(adv);
      }
      adv.ad_wallet_ej = Number(((adv.ad_wallet_ej || 0) + txn.amount_ej).toFixed(2));
      adv.updated_at = new Date().toISOString();
      db.adFundingIntents.unshift({
        id: `adf-${Date.now()}`,
        advertiser_id: adv.id,
        user_id: uid,
        amount_ej: txn.amount_ej,
        payment_channel: txn.provider,
        reference: txn.reference,
        status: 'completed',
        created_at: new Date().toISOString(),
      });
      txn.status = 'completed';
      txn.fulfilled = true;
      txn.updated_at = new Date().toISOString();
      saveDatabase();
      return { ok: true, result: { ad_wallet_ej: adv.ad_wallet_ej, advertiser: adv, transaction: txn } };
    }

    if (txn.purpose === 'market_checkout') {
      const rawItems = Array.isArray(meta.items) ? (meta.items as Array<{ product_id: string; qty?: number }>) : [];
      const shipping = String(meta.shipping_address || '').trim();
      const pref = String(meta.payout_preference || 'NGN');
      if (!rawItems.length || !shipping) {
        return { ok: false, error: 'Missing order items or shipping address.' };
      }
      let total = 0;
      const resolved: Array<{ product_id: string; title: string; qty: number; unit_price: number; seller_id?: string }> = [];
      const sellerIds = new Set<string>();
      for (const c of rawItems) {
        const p = db.marketProducts.find((x) => x.id === c.product_id);
        if (!p) continue;
        const qty = Math.max(1, Math.min(Number(p.stock || 1), Number(c.qty) || 1));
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
        p.stock = Math.max(0, Number(p.stock || 0) - qty);
      }
      if (!resolved.length) {
        return { ok: false, error: 'Selected products are no longer available.' };
      }
      total = Number(total.toFixed(2));
      const order = {
        id: `ORD-${Date.now().toString().slice(-6)}`,
        buyer_id: uid,
        seller_ids: Array.from(sellerIds),
        items: resolved,
        total_ejemma: total,
        shipping_address: shipping,
        payout_preference: pref,
        escrow_status: 'held',
        payment_reference: txn.reference,
        payment_provider: txn.provider,
        created_at: new Date().toISOString(),
      };
      db.marketOrders.unshift(order);
      db.walletTransactions.unshift({
        id: `tx-${Date.now()}`,
        user_id: uid,
        title: `Global Trade Escrow (${order.id}) via ${txn.provider.toUpperCase()}`,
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
          content: `${displayName(uid)} placed a ${total.toFixed(2)} EJEMMA escrow order (${txn.provider}).`,
        });
      }
      txn.status = 'completed';
      txn.fulfilled = true;
      txn.updated_at = new Date().toISOString();
      saveDatabase();
      return { ok: true, result: { order, balance: prof.ej_balance, transaction: txn } };
    }

    if (txn.purpose === 'job_boost' || txn.purpose === 'job_escrow') {
      const jobId = String(meta.job_id || '');
      const job = db.jobs.find((j) => j.id === jobId);
      if (!job) return { ok: false, error: 'Target job listing not found.' };
      if (txn.purpose === 'job_boost') {
        job.boosted = true;
        job.boost_expires_at = new Date(Date.now() + 7 * 86400000).toISOString();
        job.boost_budget_ej = Number(((job.boost_budget_ej || 0) + txn.amount_ej).toFixed(2));
      } else {
        job.escrow_funded = true;
        job.escrow_amount_ej = Number(((job.escrow_amount_ej || 0) + txn.amount_ej).toFixed(2));
        job.escrow_status = 'funded';
      }
      db.walletTransactions.unshift({
        id: `tx-${Date.now()}`,
        user_id: uid,
        title:
          txn.purpose === 'job_boost'
            ? `Job Boost Featured (${job.title})`
            : `Verified Job Escrow Funded (${job.title})`,
        amount_ejemma: -txn.amount_ej,
        payout_currency: txn.currency,
        status: 'completed',
        created_at: new Date().toISOString(),
      });
      txn.status = 'completed';
      txn.fulfilled = true;
      txn.updated_at = new Date().toISOString();
      saveDatabase();
      return { ok: true, result: { job, balance: prof.ej_balance, transaction: txn } };
    }

    onAuditLog(uid, verifiedBy, `payment_fulfilled_${txn.purpose}`, 'payment', txn.id, `${txn.amount_ej} EJ (${txn.provider})`);
    txn.status = 'completed';
    txn.fulfilled = true;
    txn.updated_at = new Date().toISOString();
    saveDatabase();
    return { ok: true, result: { transaction: txn } };
  }

  // ==================== ADS MANAGER ROUTES ====================

  app.get('/api/ads/public-config', (_req: Request, res: Response) => {
    res.json({ ok: true, config: AD_CONFIG });
  });

  app.post('/api/ads/enquiry', (req: Request, res: Response) => {
    const b = req.body || {};
    const business_name = String(b.business_name || '').trim().slice(0, 120);
    const contact_name = String(b.contact_name || '').trim().slice(0, 100);
    const email = String(b.email || '').trim().toLowerCase().slice(0, 120);
    const phone = String(b.phone || '').trim().slice(0, 40);
    const country = String(b.country || 'Nigeria').trim().slice(0, 80);
    const budget_usd = Math.max(0, Number(b.budget_usd || 0));
    const campaign_goal = String(b.campaign_goal || 'reach').slice(0, 40);
    const message = String(b.message || '').trim().slice(0, 1500);

    if (!business_name || !contact_name || !email.includes('@')) {
      res.status(400).json({ error: 'Business name, contact person, and valid email are required.' });
      return;
    }
    const enquiry: AdEnquiryRecord = {
      id: `enq-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      business_name,
      contact_name,
      email,
      phone,
      country,
      budget_usd,
      campaign_goal,
      message,
      status: 'new',
      created_at: new Date().toISOString(),
    };
    db.adEnquiries.unshift(enquiry);
    onSecurityCheck({
      ip: req.ip,
      eventType: 'ad_enquiry',
      text: `${business_name} ${contact_name} ${message}`,
      targetId: enquiry.id,
    });
    notifyAllOwners(
      `New Advertising Enquiry: ${business_name}`,
      `${contact_name} (${country}) requested $${budget_usd} campaign (${campaign_goal}).`,
      'user_chigozie',
      'ad_enquiry'
    );
    saveDatabase();
    pushToOwners('owner:alert', { kind: 'ad_enquiry', enquiry });
    res.json({ ok: true, enquiry });
  });

  app.get('/api/ads/active', requireAuth, (req: Request, res: Response) => {
    const placement = String(req.query.placement || 'feed').toLowerCase();
    const ads = db.adCampaigns.filter((c) => {
      if (c.status !== 'active') return false;
      if (c.spent_ej >= c.total_budget_ej) return false;
      const adv = db.advertisers.find((a) => a.id === c.advertiser_id);
      if (!adv || adv.status !== 'active' || adv.ad_wallet_ej <= 0) return false;
      return c.placement === 'all' || c.placement === placement;
    });
    res.json({ ok: true, ads });
  });

  app.post('/api/ads/event', requireAuth, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const campaignId = String(req.body?.campaign_id || '');
    const eventType = String(req.body?.event_type || 'impression');
    const c = db.adCampaigns.find((x) => x.id === campaignId);
    if (!c) {
      res.status(404).json({ error: 'Campaign not found.' });
      return;
    }
    const adv = db.advertisers.find((a) => a.id === c.advertiser_id);
    if (eventType === 'impression') {
      c.impressions += 1;
      const cost = AD_CONFIG.advertiser_rate_per_1000 / 1000;
      c.spent_ej = Number((c.spent_ej + cost).toFixed(4));
      if (adv) {
        adv.ad_wallet_ej = Math.max(0, Number((adv.ad_wallet_ej - cost).toFixed(4)));
        adv.total_spent_ej = Number((adv.total_spent_ej + cost).toFixed(4));
      }
      if (c.spent_ej >= c.total_budget_ej || (adv && adv.ad_wallet_ej <= 0)) {
        c.status = 'ended';
      }
    } else if (eventType === 'click') {
      c.clicks += 1;
    } else if (eventType === 'report') {
      c.reports_count += 1;
      const reason = String(req.body?.reason || 'Reported Sponsored Ad').slice(0, 400);
      onSecurityCheck({
        userId: authUser.id,
        ip: req.ip,
        eventType: 'ad_reported',
        text: `${c.title}: ${reason}`,
        targetId: c.id,
      });
    }
    c.updated_at = new Date().toISOString();
    saveDatabase();
    res.json({ ok: true });
  });

  app.get('/api/ads/advertiser', requireAuth, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const uid = authUser.id;
    const advertiser = db.advertisers.find((a) => a.user_id === uid) || null;
    const campaigns = db.adCampaigns.filter((c) => c.user_id === uid);
    const payment_intents = db.adFundingIntents.filter((i) => i.user_id === uid);
    res.json({
      ok: true,
      advertiser,
      campaigns,
      payment_intents,
      config: AD_CONFIG,
    });
  });

  app.post('/api/ads/advertiser/register', requireAuth, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const uid = authUser.id;
    const business_name = String(req.body?.business_name || '').trim().slice(0, 120);
    const country = String(req.body?.country || 'Nigeria').trim().slice(0, 80);
    const website = String(req.body?.website || '').trim().slice(0, 240);
    if (!business_name) {
      res.status(400).json({ error: 'Business / Advertiser name is required.' });
      return;
    }
    let adv = db.advertisers.find((a) => a.user_id === uid);
    if (adv) {
      adv.business_name = business_name;
      adv.country = country;
      adv.website = website;
      adv.updated_at = new Date().toISOString();
    } else {
      adv = {
        id: `adv-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
        user_id: uid,
        business_name,
        country,
        website,
        ad_wallet_ej: 0,
        total_spent_ej: 0,
        status: 'active',
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      db.advertisers.unshift(adv);
    }
    saveDatabase();
    res.json({ ok: true, advertiser: adv });
  });

  app.post('/api/ads/campaigns', requireAuth, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const uid = authUser.id;
    const adv = db.advertisers.find((a) => a.user_id === uid);
    if (!adv) {
      res.status(400).json({ error: 'Create your Advertiser Account first.' });
      return;
    }
    const b = req.body || {};
    const title = String(b.title || '').trim().slice(0, 120);
    const daily_budget_ej = Number(b.daily_budget_ej || 0);
    const total_budget_ej = Number(b.total_budget_ej || 0);
    if (!title || daily_budget_ej < 2 || total_budget_ej < daily_budget_ej) {
      res.status(400).json({ error: 'Campaign title, daily budget >= 2 EJ, and total budget >= daily budget required.' });
      return;
    }
    const headline = String(b.headline || title).trim().slice(0, 140);
    const caption = String(b.caption || '').trim().slice(0, 800);
    const target_url = String(b.target_url || '/advertise').trim().slice(0, 400);

    onSecurityCheck({
      userId: uid,
      ip: req.ip,
      eventType: 'ad_campaign_create',
      text: `${title} ${headline} ${caption} ${target_url}`,
      targetId: adv.id,
      amountEj: total_budget_ej,
    });

    const isOwner = isVerifiedOwnerAccount(authUser);
    const camp: AdCampaignRecord = {
      id: `camp-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      advertiser_id: adv.id,
      user_id: uid,
      business_name: adv.business_name,
      title,
      placement: ['feed', 'reels', 'stories', 'all'].includes(b.placement) ? b.placement : 'feed',
      objective: ['views', 'clicks', 'engagement'].includes(b.objective) ? b.objective : 'views',
      headline,
      caption,
      cta_text: String(b.cta_text || 'Learn More').trim().slice(0, 40),
      target_url,
      media_url: String(b.media_url || '/og-system.jpg').trim().slice(0, 2000),
      media_type: b.media_type === 'video' ? 'video' : 'image',
      daily_budget_ej,
      total_budget_ej,
      spent_ej: 0,
      impressions: 0,
      clicks: 0,
      reports_count: 0,
      target_country: String(b.target_country || 'All').trim().slice(0, 80),
      target_category: String(b.target_category || 'All').trim().slice(0, 80),
      status: isOwner && adv.ad_wallet_ej >= daily_budget_ej ? 'active' : 'pending_review',
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    db.adCampaigns.unshift(camp);
    if (camp.status === 'pending_review') {
      notifyAllOwners(
        `Ad Campaign Pending Review: ${camp.title}`,
        `${adv.business_name} submitted a ${total_budget_ej.toFixed(2)} EJ ${camp.placement} campaign.`,
        uid,
        'ad_review'
      );
      pushToOwners('owner:alert', { kind: 'ad_campaign_review', campaign: camp });
    }
    saveDatabase();
    res.json({ ok: true, campaign: camp });
  });

  app.patch('/api/ads/campaigns/:id/status', requireAuth, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const camp = db.adCampaigns.find((c) => c.id === req.params.id);
    if (!camp) {
      res.status(404).json({ error: 'Campaign not found.' });
      return;
    }
    const isOwner = isVerifiedOwnerAccount(authUser);
    if (camp.user_id !== authUser.id && !isOwner) {
      res.status(403).json({ error: 'Only the advertiser or platform owner can update this campaign.' });
      return;
    }
    const next = String(req.body?.status || '').toLowerCase();
    if (!['active', 'paused', 'ended', 'rejected'].includes(next)) {
      res.status(400).json({ error: 'Invalid status.' });
      return;
    }
    if (next === 'active' && camp.status === 'pending_review' && !isOwner) {
      res.status(403).json({ error: 'Pending campaigns must be approved by a platform owner first.' });
      return;
    }
    camp.status = next as AdCampaignRecord['status'];
    camp.updated_at = new Date().toISOString();
    saveDatabase();
    res.json({ ok: true, campaign: camp });
  });

  app.post('/api/ads/funding', requireAuth, async (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const uid = authUser.id;
    const amount_ej = Number(req.body?.amount_ej || 0);
    const channel = String(req.body?.payment_channel || 'ejemma_wallet');
    const reference = String(req.body?.reference || `ADF-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`).trim();
    if (!Number.isFinite(amount_ej) || amount_ej < 2) {
      res.status(400).json({ error: 'Minimum ad wallet funding is 2.00 EJ.' });
      return;
    }
    const adv = db.advertisers.find((a) => a.user_id === uid);
    if (!adv) {
      res.status(400).json({ error: 'Create your Advertiser Account first.' });
      return;
    }

    if (channel === 'ejemma_wallet') {
      const prof = getProfile(uid);
      if ((prof.ej_balance || 0) < amount_ej) {
        res.status(400).json({ error: `Insufficient EJEMMA balance (${Number(prof.ej_balance || 0).toFixed(2)} EJ available).` });
        return;
      }
      prof.ej_balance = Number(((prof.ej_balance || 0) - amount_ej).toFixed(2));
      adv.ad_wallet_ej = Number(((adv.ad_wallet_ej || 0) + amount_ej).toFixed(2));
      adv.updated_at = new Date().toISOString();
      db.walletTransactions.unshift({
        id: `tx-${Date.now()}`,
        user_id: uid,
        title: `Transferred to Ads Wallet (${adv.business_name})`,
        amount_ejemma: -amount_ej,
        payout_currency: 'USD',
        status: 'completed',
        created_at: new Date().toISOString(),
      });
      db.adFundingIntents.unshift({
        id: `adf-${Date.now()}`,
        advertiser_id: adv.id,
        user_id: uid,
        amount_ej,
        payment_channel: 'ejemma_wallet',
        reference,
        status: 'completed',
        created_at: new Date().toISOString(),
      });
      saveDatabase();
      res.json({
        ok: true,
        message: `Funded ${amount_ej.toFixed(2)} EJ to your Ad Wallet from EJEMMA balance.`,
        ad_wallet_ej: adv.ad_wallet_ej,
        balance: prof.ej_balance,
      });
      return;
    }

    // Bank transfer waits for owner verification
    if (channel === 'bank_transfer') {
      const intent: AdFundingIntentRecord = {
        id: `adf-${Date.now()}`,
        advertiser_id: adv.id,
        user_id: uid,
        amount_ej,
        payment_channel: 'bank_transfer',
        reference,
        status: 'pending_verification',
        created_at: new Date().toISOString(),
      };
      db.adFundingIntents.unshift(intent);
      const txn: PaymentTransactionRecord = {
        id: `pay-${Date.now()}`,
        reference,
        user_id: uid,
        provider: 'bank_transfer',
        purpose: 'ads_funding',
        amount_ej,
        currency: 'USD',
        local_amount: amount_ej,
        status: 'pending_verification',
        metadata: { advertiser_id: adv.id, intent_id: intent.id },
        fulfilled: false,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      db.paymentTransactions.unshift(txn);
      notifyAllOwners(
        `Bank Transfer Ad Funding Pending (${amount_ej.toFixed(2)} EJ)`,
        `${displayName(uid)} (${adv.business_name}) submitted bank transfer ref: ${reference}`,
        uid,
        'payment_review'
      );
      pushToOwners('owner:alert', { kind: 'payment_review', transaction: txn });
      saveDatabase();
      res.json({
        ok: true,
        pendingVerification: true,
        message: `Bank transfer reference ${reference} recorded. Owners have been notified for verification.`,
        intent,
        transaction: txn,
      });
      return;
    }

    // External payment gateways must go through /api/payments/init
    res.status(400).json({
      error: 'Use Paystack / Flutterwave / Stripe checkout flow via Unified Payment Checkout.',
      usePaymentInit: true,
    });
  });

  // ==================== UNIFIED PAYMENTS (PAYSTACK / FLUTTERWAVE / STRIPE / WALLET) ====================

  app.get('/api/payments/providers', requireAuth, async (_req: Request, res: Response) => {
    const fx = await getServerFxRates().catch(() => ({ rates: { NGN: 1600, GHS: 15.5, KES: 129, GBP: 0.79, EUR: 0.92 }, date: '', provider: 'fallback' }));
    res.json({
      ok: true,
      providers: {
        ejemma_wallet: true,
        bank_transfer: true,
        paystack: Boolean(String(process.env.PAYSTACK_SECRET_KEY || '').trim()),
        flutterwave: Boolean(String(process.env.FLUTTERWAVE_SECRET_KEY || '').trim()),
        stripe: Boolean(String(process.env.STRIPE_SECRET_KEY || '').trim()),
      },
      fx: { rates: fx.rates, date: fx.date },
    });
  });

  app.get('/api/payments/history', requireAuth, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const items = db.paymentTransactions.filter((t) => t.user_id === authUser.id);
    res.json({ ok: true, transactions: items });
  });

  app.post('/api/payments/init', requireAuth, async (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const uid = authUser.id;
    const prof = getProfile(uid);
    const b = req.body || {};
    const provider = String(b.provider || 'ejemma_wallet').toLowerCase() as PaymentTransactionRecord['provider'];
    const purpose = String(b.purpose || 'wallet_topup') as PaymentPurpose;
    const amount_ej = Number(b.amount_ej || 0);
    const currency = String(b.currency || (provider === 'paystack' || provider === 'flutterwave' ? 'NGN' : 'USD')).toUpperCase();
    const metadata = (b.metadata && typeof b.metadata === 'object' ? b.metadata : {}) as Record<string, unknown>;

    if (!['ejemma_wallet', 'paystack', 'flutterwave', 'stripe', 'bank_transfer'].includes(provider)) {
      res.status(400).json({ error: 'Unsupported payment provider.' });
      return;
    }
    if (!['ads_funding', 'market_checkout', 'job_boost', 'job_escrow', 'wallet_topup'].includes(purpose)) {
      res.status(400).json({ error: 'Unsupported payment purpose.' });
      return;
    }
    if (!Number.isFinite(amount_ej) || amount_ej < 1 || amount_ej > 50000) {
      res.status(400).json({ error: 'Payment amount must be between 1 and 50,000 EJ.' });
      return;
    }

    onSecurityCheck({
      userId: uid,
      ip: req.ip,
      eventType: 'payment_init',
      text: `${purpose} via ${provider} ${amount_ej} EJ`,
      amountEj: amount_ej,
    });

    const fx = await getServerFxRates().catch(() => ({ rates: { NGN: 1600, GHS: 15.5, KES: 129, GBP: 0.79, EUR: 0.92 } as Record<string, number>, date: '', provider: 'fallback' }));
    const fxRate = currency === 'USD' ? 1 : Number((fx.rates as Record<string, number>)[currency] || (currency === 'NGN' ? 1600 : 1));
    const local_amount = Number((amount_ej * fxRate).toFixed(2));
    const reference = `MM-${purpose.toUpperCase()}-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;

    const txn: PaymentTransactionRecord = {
      id: `pay-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      reference,
      user_id: uid,
      provider,
      purpose,
      amount_ej,
      currency,
      local_amount,
      status: 'pending',
      metadata,
      fulfilled: false,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };

    if (provider === 'ejemma_wallet') {
      if (purpose === 'wallet_topup') {
        res.status(400).json({ error: 'Cannot top up EJEMMA wallet using itself. Choose Paystack, Flutterwave, or Stripe.' });
        return;
      }
      if ((prof.ej_balance || 0) < amount_ej) {
        res.status(400).json({ error: `Insufficient EJEMMA balance (${Number(prof.ej_balance || 0).toFixed(2)} EJ available).` });
        return;
      }
      prof.ej_balance = Number(((prof.ej_balance || 0) - amount_ej).toFixed(2));
      db.paymentTransactions.unshift(txn);
      const out = fulfillPaymentTransaction(txn, 'ejemma_wallet');
      if (!out.ok) {
        // roll back balance if fulfillment validation failed
        prof.ej_balance = Number(((prof.ej_balance || 0) + amount_ej).toFixed(2));
        txn.status = 'failed';
        saveDatabase();
        res.status(400).json({ error: out.error || 'Could not settle payment.' });
        return;
      }
      res.json({ ok: true, paid: true, transaction: txn, ...(out.result || {}) });
      return;
    }

    if (provider === 'bank_transfer') {
      txn.status = 'pending_verification';
      db.paymentTransactions.unshift(txn);
      notifyAllOwners(
        `Bank Transfer Pending (${amount_ej.toFixed(2)} EJ)`,
        `${displayName(uid)} initiated ${purpose} via bank transfer (Ref: ${reference}).`,
        uid,
        'payment_review'
      );
      pushToOwners('owner:alert', { kind: 'payment_review', transaction: txn });
      saveDatabase();
      res.json({
        ok: true,
        paid: false,
        pendingVerification: true,
        reference,
        transaction: txn,
        message: `Transfer reference ${reference} recorded. Owners will verify and settle shortly.`,
      });
      return;
    }

    const origin = getOriginFromReq(req);
    const email = authUser.email || `${uid}@metamoon.sw`;
    const callbackUrl = `${origin}/?mm_pay_ref=${encodeURIComponent(reference)}&mm_pay_provider=${encodeURIComponent(provider)}`;

    if (provider === 'paystack') {
      const secret = String(process.env.PAYSTACK_SECRET_KEY || '').trim();
      if (!secret) {
        res.status(503).json({
          error: 'Paystack checkout requires PAYSTACK_SECRET_KEY in server environment secrets. Use EJEMMA Wallet or configure Paystack secret.',
        });
        return;
      }
      try {
        const payRes = await fetch('https://api.paystack.co/transaction/initialize', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${secret}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            email,
            amount: Math.round(local_amount * 100),
            currency: ['NGN', 'GHS', 'ZAR', 'KES', 'USD'].includes(currency) ? currency : 'NGN',
            reference,
            callback_url: callbackUrl,
            metadata: { user_id: uid, purpose, amount_ej },
          }),
        });
        const pj = (await payRes.json()) as { status?: boolean; message?: string; data?: { authorization_url?: string; reference?: string } };
        if (!payRes.ok || !pj.status || !pj.data?.authorization_url) {
          res.status(502).json({ error: pj.message || 'Paystack initialization failed.' });
          return;
        }
        txn.provider_response = pj.data;
        db.paymentTransactions.unshift(txn);
        saveDatabase();
        res.json({ ok: true, authorization_url: pj.data.authorization_url, reference, transaction: txn });
        return;
      } catch (err) {
        res.status(502).json({ error: err instanceof Error ? err.message : 'Paystack connection failed.' });
        return;
      }
    }

    if (provider === 'flutterwave') {
      const secret = String(process.env.FLUTTERWAVE_SECRET_KEY || '').trim();
      if (!secret) {
        res.status(503).json({
          error: 'Flutterwave checkout requires FLUTTERWAVE_SECRET_KEY in server environment secrets. Use EJEMMA Wallet or configure Flutterwave secret.',
        });
        return;
      }
      try {
        const flwRes = await fetch('https://api.flutterwave.com/v3/payments', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${secret}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            tx_ref: reference,
            amount: local_amount,
            currency,
            redirect_url: callbackUrl,
            customer: { email, name: displayName(uid) },
            customizations: { title: 'META-MOON S.W Payment', description: `EJemma Settlement (${purpose})` },
          }),
        });
        const fj = (await flwRes.json()) as { status?: string; message?: string; data?: { link?: string } };
        if (!flwRes.ok || fj.status !== 'success' || !fj.data?.link) {
          res.status(502).json({ error: fj.message || 'Flutterwave initialization failed.' });
          return;
        }
        txn.provider_response = fj.data;
        db.paymentTransactions.unshift(txn);
        saveDatabase();
        res.json({ ok: true, authorization_url: fj.data.link, reference, transaction: txn });
        return;
      } catch (err) {
        res.status(502).json({ error: err instanceof Error ? err.message : 'Flutterwave connection failed.' });
        return;
      }
    }

    if (provider === 'stripe') {
      const secret = String(process.env.STRIPE_SECRET_KEY || '').trim();
      if (!secret) {
        res.status(503).json({
          error: 'Stripe checkout requires STRIPE_SECRET_KEY in server environment secrets. Use EJEMMA Wallet or configure Stripe secret.',
        });
        return;
      }
      try {
        const params = new URLSearchParams();
        params.set('mode', 'payment');
        params.set('success_url', `${origin}/?mm_pay_ref=${encodeURIComponent(reference)}&mm_pay_provider=stripe&session_id={CHECKOUT_SESSION_ID}`);
        params.set('cancel_url', `${origin}/?mm_pay_cancelled=1`);
        params.set('client_reference_id', reference);
        params.set('customer_email', email);
        params.set('line_items[0][price_data][currency]', currency.toLowerCase());
        params.set('line_items[0][price_data][unit_amount]', String(Math.round(local_amount * 100)));
        params.set('line_items[0][price_data][product_data][name]', `META-MOON S.W (${purpose})`);
        params.set('line_items[0][quantity]', '1');

        const stRes = await fetch('https://api.stripe.com/v1/checkout/sessions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${secret}`,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: params.toString(),
        });
        const sj = (await stRes.json()) as { id?: string; url?: string; error?: { message?: string } };
        if (!stRes.ok || !sj.url) {
          res.status(502).json({ error: sj.error?.message || 'Stripe session creation failed.' });
          return;
        }
        txn.provider_response = { session_id: sj.id, url: sj.url };
        db.paymentTransactions.unshift(txn);
        saveDatabase();
        res.json({ ok: true, authorization_url: sj.url, reference, transaction: txn });
        return;
      } catch (err) {
        res.status(502).json({ error: err instanceof Error ? err.message : 'Stripe connection failed.' });
        return;
      }
    }
  });

  app.post('/api/payments/verify', requireAuth, async (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const reference = String(req.body?.reference || '').trim();
    const sessionId = String(req.body?.session_id || '').trim();
    if (!reference) {
      res.status(400).json({ error: 'Payment reference is required.' });
      return;
    }
    const txn = db.paymentTransactions.find((t) => t.reference === reference && (t.user_id === authUser.id || isVerifiedOwnerAccount(authUser)));
    if (!txn) {
      res.status(404).json({ error: 'Payment transaction not found.' });
      return;
    }
    if (txn.fulfilled && txn.status === 'completed') {
      res.json({ ok: true, alreadyFulfilled: true, transaction: txn });
      return;
    }

    let verified = false;
    if (txn.provider === 'paystack') {
      const secret = String(process.env.PAYSTACK_SECRET_KEY || '').trim();
      if (!secret) {
        res.status(503).json({ error: 'PAYSTACK_SECRET_KEY missing on server.' });
        return;
      }
      const vr = await fetch(`https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`, {
        headers: { Authorization: `Bearer ${secret}` },
      });
      const vj = (await vr.json()) as { status?: boolean; data?: { status?: string } };
      verified = Boolean(vr.ok && vj.status && vj.data?.status === 'success');
    } else if (txn.provider === 'flutterwave') {
      const secret = String(process.env.FLUTTERWAVE_SECRET_KEY || '').trim();
      if (!secret) {
        res.status(503).json({ error: 'FLUTTERWAVE_SECRET_KEY missing on server.' });
        return;
      }
      const vr = await fetch(`https://api.flutterwave.com/v3/transactions/verify_by_reference?tx_ref=${encodeURIComponent(reference)}`, {
        headers: { Authorization: `Bearer ${secret}` },
      });
      const vj = (await vr.json()) as { status?: string; data?: { status?: string } };
      verified = Boolean(vr.ok && vj.status === 'success' && vj.data?.status === 'successful');
    } else if (txn.provider === 'stripe') {
      const secret = String(process.env.STRIPE_SECRET_KEY || '').trim();
      const sid = sessionId || String((txn.provider_response as Record<string, unknown>)?.session_id || '');
      if (!secret || !sid) {
        res.status(503).json({ error: 'STRIPE_SECRET_KEY or session_id missing.' });
        return;
      }
      const sr = await fetch(`https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sid)}`, {
        headers: { Authorization: `Bearer ${secret}` },
      });
      const sj = (await sr.json()) as { payment_status?: string };
      verified = Boolean(sr.ok && sj.payment_status === 'paid');
    }

    if (!verified) {
      res.status(402).json({ error: 'Payment has not been confirmed by the gateway yet.' });
      return;
    }

    const out = fulfillPaymentTransaction(txn, `${txn.provider}_verify`);
    if (!out.ok) {
      res.status(400).json({ error: out.error || 'Payment fulfillment failed.' });
      return;
    }
    res.json({ ok: true, verified: true, ...(out.result || {}) });
  });

  app.post('/api/payments/webhook', (req: Request, res: Response) => {
    const paystackSig = String(req.headers['x-paystack-signature'] || '');
    const flwHash = String(req.headers['verif-hash'] || '');
    const paystackSecret = String(process.env.PAYSTACK_SECRET_KEY || '').trim();
    const flwSecretHash = String(process.env.FLUTTERWAVE_WEBHOOK_HASH || process.env.FLUTTERWAVE_SECRET_KEY || '').trim();

    const bodyStr = JSON.stringify(req.body || {});
    let reference = '';
    if (paystackSig && paystackSecret) {
      const computed = crypto.createHmac('sha512', paystackSecret).update(bodyStr).digest('hex');
      if (computed !== paystackSig) {
        res.status(401).json({ error: 'Invalid Paystack webhook signature.' });
        return;
      }
      if (req.body?.event === 'charge.success') {
        reference = String(req.body?.data?.reference || '');
      }
    } else if (flwHash && flwSecretHash) {
      if (flwHash !== flwSecretHash) {
        res.status(401).json({ error: 'Invalid Flutterwave webhook signature.' });
        return;
      }
      if (req.body?.data?.status === 'successful') {
        reference = String(req.body?.data?.tx_ref || '');
      }
    } else {
      res.status(400).json({ error: 'Missing webhook signature or provider configuration.' });
      return;
    }

    if (reference) {
      const txn = db.paymentTransactions.find((t) => t.reference === reference);
      if (txn && !txn.fulfilled) {
        fulfillPaymentTransaction(txn, 'webhook');
      }
    }
    res.json({ received: true });
  });

  // Owner manual settlement for pending bank transfer transactions
  app.post('/api/owner/payments/:id/decision', requireOwner, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const txn = db.paymentTransactions.find((t) => t.id === req.params.id || t.reference === req.params.id);
    if (!txn) {
      res.status(404).json({ error: 'Payment transaction not found.' });
      return;
    }
    const decision = String(req.body?.decision || 'approve');
    if (decision === 'reject') {
      txn.status = 'failed';
      txn.updated_at = new Date().toISOString();
      onAuditLog(authUser.id, authUser.email, 'reject_bank_payment', 'payment', txn.id, txn.reference);
      saveDatabase();
      res.json({ ok: true, transaction: txn });
      return;
    }
    const out = fulfillPaymentTransaction(txn, authUser.email);
    if (!out.ok) {
      res.status(400).json({ error: out.error || 'Could not settle transaction.' });
      return;
    }
    onAuditLog(authUser.id, authUser.email, 'approve_bank_payment', 'payment', txn.id, `${txn.amount_ej} EJ (${txn.purpose})`);
    res.json({ ok: true, ...(out.result || {}) });
  });

  // Jobs Boost & Escrow Funding Endpoints
  app.post('/api/jobs/:id/boost', requireAuth, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const job = db.jobs.find((j) => j.id === req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job listing not found.' });
      return;
    }
    if (job.poster_id !== authUser.id && !isVerifiedOwnerAccount(authUser)) {
      res.status(403).json({ error: 'Only the job poster can boost this listing.' });
      return;
    }
    const amount_ej = Math.max(2, Math.min(500, Number(req.body?.amount_ej || 5)));
    const prof = getProfile(authUser.id);
    if ((prof.ej_balance || 0) < amount_ej) {
      res.status(400).json({ error: `Need ${amount_ej.toFixed(2)} EJEMMA in wallet to boost this job.` });
      return;
    }
    prof.ej_balance = Number(((prof.ej_balance || 0) - amount_ej).toFixed(2));
    const txn: PaymentTransactionRecord = {
      id: `pay-${Date.now()}`,
      reference: `JBST-${Date.now()}`,
      user_id: authUser.id,
      provider: 'ejemma_wallet',
      purpose: 'job_boost',
      amount_ej,
      currency: 'USD',
      local_amount: amount_ej,
      status: 'pending',
      metadata: { job_id: job.id },
      fulfilled: false,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    db.paymentTransactions.unshift(txn);
    const out = fulfillPaymentTransaction(txn, 'ejemma_wallet');
    res.json({ ok: true, ...(out.result || {}) });
  });

  app.post('/api/jobs/:id/escrow-fund', requireAuth, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const job = db.jobs.find((j) => j.id === req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Job listing not found.' });
      return;
    }
    if (job.poster_id !== authUser.id && !isVerifiedOwnerAccount(authUser)) {
      res.status(403).json({ error: 'Only the employer can fund hiring escrow.' });
      return;
    }
    const amount_ej = Math.max(5, Number(req.body?.amount_ej || job.ejemma_salary || 10));
    const prof = getProfile(authUser.id);
    if ((prof.ej_balance || 0) < amount_ej) {
      res.status(400).json({ error: `Need ${amount_ej.toFixed(2)} EJEMMA in wallet to fund hiring escrow.` });
      return;
    }
    prof.ej_balance = Number(((prof.ej_balance || 0) - amount_ej).toFixed(2));
    const txn: PaymentTransactionRecord = {
      id: `pay-${Date.now()}`,
      reference: `JESC-${Date.now()}`,
      user_id: authUser.id,
      provider: 'ejemma_wallet',
      purpose: 'job_escrow',
      amount_ej,
      currency: 'USD',
      local_amount: amount_ej,
      status: 'pending',
      metadata: { job_id: job.id },
      fulfilled: false,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    db.paymentTransactions.unshift(txn);
    const out = fulfillPaymentTransaction(txn, 'ejemma_wallet');
    res.json({ ok: true, ...(out.result || {}) });
  });

  return { fulfillPaymentTransaction };
}
