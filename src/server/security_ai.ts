import crypto from 'node:crypto';
import type { Express, Request, Response, NextFunction } from 'express';
import { GoogleGenAI } from '@google/genai';
import {
  OWNER_EMAILS,
  isVerifiedOwnerAccount,
  generateAuditId,
  type BasicAuthAccount,
} from './owners.ts';

export type SecurityCategory =
  | 'fraud_scam'
  | 'hacking_bruteforce'
  | 'phishing_link'
  | 'impersonation'
  | 'harassment_threat'
  | 'operational_issue';

export interface SecurityIncidentRecord {
  id: string;
  category: SecurityCategory;
  status: 'suspected' | 'verified' | 'resolved' | 'dismissed';
  severity: 'low' | 'medium' | 'high' | 'critical';
  confidence: number;
  title: string;
  summary: string;
  target_user_id?: string;
  target_label?: string;
  evidence: string[];
  recommended_action: string;
  consequences: string;
  auto_protection_taken?: string;
  detected_at: string;
  updated_at: string;
}

export type ApprovalActionType =
  | 'permanent_ban'
  | 'suspend_account'
  | 'delete_account'
  | 'freeze_payout'
  | 'remove_campaign'
  | 'remove_job'
  | 'refund_order';

export interface AIActionRequestRecord {
  id: string;
  incident_id?: string;
  action_type: ApprovalActionType;
  target_type: 'user' | 'withdrawal' | 'campaign' | 'job' | 'order';
  target_id: string;
  target_label: string;
  severity: 'medium' | 'high' | 'critical';
  summary: string;
  reason: string;
  evidence: string[];
  consequences: string;
  ai_forensic_brief?: string;
  status: 'pending' | 'info_requested' | 'approved' | 'rejected';
  decided_by?: string;
  decision_note?: string;
  created_at: string;
  decided_at?: string;
}

export interface OwnerAiMessageRecord {
  id: string;
  sender_role: 'ai' | 'owner';
  sender_id: string;
  sender_email: string;
  sender_name: string;
  content: string;
  incident_id?: string;
  approval_id?: string;
  created_at: string;
}

export interface OwnerAuditLogRecord {
  id: string;
  actor_id: string;
  actor_email: string;
  action: string;
  target_type: string;
  target_id: string;
  details: string;
  created_at: string;
}

export interface SecurityAiStore {
  users: Array<BasicAuthAccount & Record<string, any>>;
  profiles: Record<string, any>;
  posts: Array<any>;
  jobs: Array<any>;
  marketOrders: Array<any>;
  withdrawals: Array<any>;
  advertisers: Array<any>;
  adCampaigns: Array<any>;
  adEnquiries: Array<any>;
  paymentTransactions: Array<any>;
  securityIncidents: SecurityIncidentRecord[];
  aiActionRequests: AIActionRequestRecord[];
  ownerAiMessages: OwnerAiMessageRecord[];
  ownerAuditLogs: OwnerAuditLogRecord[];
}

export interface SecurityAiDeps {
  db: SecurityAiStore;
  saveDatabase: () => void;
  requireOwner: (req: Request, res: Response, next: NextFunction) => Promise<void>;
  getProfile: (uid: string) => any;
  displayName: (uid: string) => string;
  createNotification: (n: any) => void;
  pushToOwners: (event: string, data: unknown) => void;
  getRealtimeStats: () => { connectedSockets: number; onlineUsers: number };
}

export function ensureSecurityAiArrays(db: Partial<SecurityAiStore>): void {
  if (!Array.isArray(db.securityIncidents)) db.securityIncidents = [];
  if (!Array.isArray(db.aiActionRequests)) db.aiActionRequests = [];
  if (!Array.isArray(db.ownerAiMessages)) db.ownerAiMessages = [];
  if (!Array.isArray(db.ownerAuditLogs)) db.ownerAuditLogs = [];
}

export function registerSecurityAiRoutes(app: Express, deps: SecurityAiDeps) {
  const {
    db,
    saveDatabase,
    requireOwner,
    getProfile,
    displayName,
    createNotification,
    pushToOwners,
    getRealtimeStats,
  } = deps;

  ensureSecurityAiArrays(db);

  // Seed initial welcome brief in Private 3-Owner AI Channel if empty
  if (db.ownerAiMessages.length === 0) {
    db.ownerAiMessages.push({
      id: generateAuditId('oai'),
      sender_role: 'ai',
      sender_id: 'metamoon-ai-security',
      sender_email: 'ai-security@metamoon.sw',
      sender_name: 'META-MOON AI Security Officer',
      content:
        'Private Owner AI Command Channel initialized for kchigozie37@gmail.com, chigosbestupdate@gmail.com, and jochigos@gmail.com. Safe reversible protections run automatically; irreversible actions (bans, deletions, financial transfers, privilege changes) always queue for your Approve / Reject / Request Info decision. End-to-end encrypted Messenger threads are strictly never inspected.',
      created_at: new Date().toISOString(),
    });
    saveDatabase();
  }

  const loginFailureTracker = new Map<string, { count: number; firstAt: number; lastTarget: string }>();
  const throttledTargets = new Map<string, number>();

  function recordAuditLog(
    actorId: string,
    actorEmail: string,
    action: string,
    targetType: string,
    targetId: string,
    details: string
  ) {
    const entry: OwnerAuditLogRecord = {
      id: generateAuditId('aud'),
      actor_id: actorId,
      actor_email: actorEmail,
      action,
      target_type: targetType,
      target_id: targetId,
      details,
      created_at: new Date().toISOString(),
    };
    db.ownerAuditLogs.unshift(entry);
    if (db.ownerAuditLogs.length > 500) db.ownerAuditLogs.length = 500;
    return entry;
  }

  async function sendOwnerAlertEmail(subject: string, htmlBody: string) {
    const resendKey = String(process.env.RESEND_API_KEY || '').trim();
    if (!resendKey) return false;
    try {
      const resp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${resendKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: process.env.RESEND_FROM_EMAIL || 'META-MOON AI Security <onboarding@resend.dev>',
          to: [...OWNER_EMAILS],
          subject,
          html: htmlBody,
        }),
      });
      return resp.ok;
    } catch {
      return false;
    }
  }

  function queueApprovalRequest(reqInput: Omit<AIActionRequestRecord, 'id' | 'status' | 'created_at'>) {
    const dup = db.aiActionRequests.find(
      (a) =>
        (a.status === 'pending' || a.status === 'info_requested') &&
        a.target_id === reqInput.target_id &&
        a.action_type === reqInput.action_type
    );
    if (dup) return dup;
    const item: AIActionRequestRecord = {
      ...reqInput,
      id: generateAuditId('act'),
      status: 'pending',
      created_at: new Date().toISOString(),
    };
    db.aiActionRequests.unshift(item);
    if (db.aiActionRequests.length > 250) db.aiActionRequests.length = 250;
    pushToOwners('owner:approval_request', item);
    return item;
  }

  function createIncident(
    inc: Omit<SecurityIncidentRecord, 'id' | 'detected_at' | 'updated_at'>,
    approvalSpec?: Omit<AIActionRequestRecord, 'id' | 'status' | 'created_at' | 'incident_id'>
  ) {
    const nowIso = new Date().toISOString();
    const record: SecurityIncidentRecord = {
      ...inc,
      id: generateAuditId('sec'),
      detected_at: nowIso,
      updated_at: nowIso,
    };
    db.securityIncidents.unshift(record);
    if (db.securityIncidents.length > 300) db.securityIncidents.length = 300;

    let approval: AIActionRequestRecord | undefined;
    if (approvalSpec) {
      approval = queueApprovalRequest({ ...approvalSpec, incident_id: record.id });
    }

    const aiMsg: OwnerAiMessageRecord = {
      id: generateAuditId('oai'),
      sender_role: 'ai',
      sender_id: 'metamoon-ai-security',
      sender_email: 'ai-security@metamoon.sw',
      sender_name: 'META-MOON AI Security Officer',
      content: `[${record.status.toUpperCase()} · ${record.severity.toUpperCase()}] ${record.title}\n${record.summary}\nRecommended action: ${record.recommended_action}${
        record.auto_protection_taken ? `\nAuto protection applied: ${record.auto_protection_taken}` : ''
      }`,
      incident_id: record.id,
      approval_id: approval?.id,
      created_at: nowIso,
    };
    db.ownerAiMessages.push(aiMsg);
    if (db.ownerAiMessages.length > 300) db.ownerAiMessages.splice(0, db.ownerAiMessages.length - 300);

    for (const u of db.users) {
      if (isVerifiedOwnerAccount(u)) {
        createNotification({
          to_user_id: u.id,
          actor_id: inc.target_user_id || 'user_chigozie',
          actor_name: 'META-MOON AI Security',
          actor_avatar: '/pwa-192x192.png',
          type: 'security_alert',
          title: `${record.severity.toUpperCase()}: ${record.title}`,
          content: record.summary,
        });
      }
    }

    pushToOwners('owner:security_incident', { incident: record, approval, message: aiMsg });
    if (record.severity === 'high' || record.severity === 'critical') {
      void sendOwnerAlertEmail(
        `[META-MOON AI Security] ${record.severity.toUpperCase()}: ${record.title}`,
        `<h3>${record.title}</h3>
         <p><b>Status:</b> ${record.status.toUpperCase()} (${record.confidence}% confidence)</p>
         <p><b>Summary:</b> ${record.summary}</p>
         <p><b>Recommended Action:</b> ${record.recommended_action}</p>
         <p><b>Consequences:</b> ${record.consequences}</p>
         <p>Log into the META-MOON AI Owner Command Centre to Approve, Reject, or Request More Information.</p>`
      );
    }
    saveDatabase();
    return { incident: record, approval };
  }

  /**
   * Core Security Analyzer.
   * PRIVACY GUARANTEE: Strictly skips E2EE messages (`isE2ee === true` or `⟦MM_E2EE⟧`).
   */
  function analyzeSecurityEvent(input: {
    userId?: string;
    ip?: string;
    eventType: string;
    text?: string;
    targetId?: string;
    amountEj?: number;
    isE2ee?: boolean;
  }) {
    if (input.isE2ee) {
      return null;
    }
    const rawText = String(input.text || '');
    if (rawText.includes('⟦MM_E2EE⟧')) {
      return null;
    }
    const lower = rawText.toLowerCase();
    const actor = input.userId ? db.users.find((u) => u.id === input.userId) : undefined;
    const actorLabel = actor ? `${actor.fullName} (${actor.email || actor.phone || actor.id})` : input.targetId || input.ip || 'Unknown Actor';

    // 1. Brute Force / Failed Login Monitor
    if (input.eventType === 'login_failed') {
      const key = String(input.ip || input.targetId || 'unknown');
      const now = Date.now();
      const prev = loginFailureTracker.get(key);
      const bucket = !prev || now - prev.firstAt > 600000 ? { count: 1, firstAt: now, lastTarget: String(input.targetId || '') } : { ...prev, count: prev.count + 1, lastTarget: String(input.targetId || prev.lastTarget) };
      loginFailureTracker.set(key, bucket);
      if (bucket.count >= 5) {
        throttledTargets.set(key, now + 15 * 60 * 1000);
        return createIncident(
          {
            category: 'hacking_bruteforce',
            status: 'verified',
            severity: 'high',
            confidence: 92,
            title: 'Repeated Failed Login / Credential Stuffing Detected',
            summary: `${bucket.count} consecutive failed authentication attempts targeting ${bucket.lastTarget || key}.`,
            target_user_id: actor?.id,
            target_label: bucket.lastTarget || key,
            evidence: [
              `Attempts in 10m window: ${bucket.count}`,
              `Source identifier: ${key}`,
              `Target account: ${bucket.lastTarget || 'N/A'}`,
            ],
            recommended_action: 'Review source IP & temporarily lock or reset credentials for targeted account.',
            consequences: 'If ignored, automated credential stuffing could compromise non-2FA accounts.',
            auto_protection_taken: 'Temporary 15-minute rate throttle applied cleanly (reversible).',
          },
          actor
            ? {
                action_type: 'suspend_account',
                target_type: 'user',
                target_id: actor.id,
                target_label: actorLabel,
                severity: 'high',
                summary: `Suspend targeted/compromised account ${actorLabel} pending password reset.`,
                reason: `${bucket.count} failed logins detected in 10 minutes.`,
                evidence: [`IP/Source: ${key}`, `Attempts: ${bucket.count}`],
                consequences: 'Account will be locked out until unlocked by an owner.',
              }
            : undefined
        );
      }
      return null;
    }

    // 2. Fraud / Advance-Fee Scam Detection
    if (/(advance fee|send registration fee|western union fee|scam wire|double your money|send seed phrase|metamask seed|pin code to claim)/i.test(lower)) {
      return createIncident(
        {
          category: 'fraud_scam',
          status: 'verified',
          severity: 'high',
          confidence: 94,
          title: 'Advance-Fee / Wallet Credential Scam Pattern Detected',
          summary: `High-risk scam wording intercepted on ${input.eventType} by ${actorLabel}.`,
          target_user_id: actor?.id,
          target_label: actorLabel,
          evidence: [`Event: ${input.eventType}`, `Snippet: ${rawText.slice(0, 180)}`],
          recommended_action: 'Suspend offending account or remove scam listing after verifying intent.',
          consequences: 'Users could be tricked into off-platform payments or credential theft.',
          auto_protection_taken: 'Submission blocked from publishing before reaching users.',
        },
        actor && !isVerifiedOwnerAccount(actor)
          ? {
              action_type: 'suspend_account',
              target_type: 'user',
              target_id: actor.id,
              target_label: actorLabel,
              severity: 'high',
              summary: `Suspend ${actorLabel} for attempting advance-fee or wallet-seed fraud.`,
              reason: `Triggered fraud signature during ${input.eventType}.`,
              evidence: [`Matched text: ${rawText.slice(0, 160)}`],
              consequences: 'Account loses access to Marketplace, Jobs, and Messenger.',
            }
          : undefined
      );
    }

    // 3. Phishing / Malicious Links
    if (/(https?:\/\/[^\s]*(?:free-nitro|claim-airdrop|wallet-connect-verify|login-verify-metamoon|bit\.ly\/|tinyurl\.com\/))/i.test(lower)) {
      return createIncident({
        category: 'phishing_link',
        status: 'suspected',
        severity: 'medium',
        confidence: 76,
        title: 'Suspicious / Phishing URL Pattern Flagged',
        summary: `Potentially deceptive external redirect or phishing domain detected during ${input.eventType}.`,
        target_user_id: actor?.id,
        target_label: actorLabel,
        evidence: [`Actor: ${actorLabel}`, `Text excerpt: ${rawText.slice(0, 160)}`],
        recommended_action: 'Inspect destination URL before permitting ad/post visibility.',
        consequences: 'Suspicious shortlinks can mask malicious redirects.',
        auto_protection_taken: 'Flagged for review in AI Owner Command Centre.',
      });
    }

    // 4. Owner / Official Impersonation Attempt
    if (
      actor &&
      !isVerifiedOwnerAccount(actor) &&
      /(official meta-?moon owner|chigozirim admin|kchigozie37|chigosbestupdate|jochigos|meta-?moon support team)/i.test(lower)
    ) {
      return createIncident(
        {
          category: 'impersonation',
          status: 'verified',
          severity: 'high',
          confidence: 89,
          title: 'Owner / Official Support Impersonation Attempt',
          summary: `Non-owner account ${actorLabel} attempted to adopt Owner or Official Support identity.`,
          target_user_id: actor.id,
          target_label: actorLabel,
          evidence: [`Account Email: ${actor.email || 'none'}`, `Impersonation phrase: ${rawText.slice(0, 140)}`],
          recommended_action: 'Suspend impersonating account immediately.',
          consequences: 'Impersonators frequently deceive members into sending EJemma or login credentials.',
          auto_protection_taken: 'Flagged profile identity for Owner review.',
        },
        {
          action_type: 'permanent_ban',
          target_type: 'user',
          target_id: actor.id,
          target_label: actorLabel,
          severity: 'critical',
          summary: `Permanently ban impersonating account ${actorLabel}.`,
          reason: 'Claimed official owner/admin authority while not on verified owner allowlist.',
          evidence: [`User ID: ${actor.id}`, `Excerpt: ${rawText.slice(0, 140)}`],
          consequences: 'Permanent ban revokes login and freezes any unverified balances.',
        }
      );
    }

    // 5. Harassment / Threat Detection
    if (/(kill yourself|i will kill|bomb threat|extort you|leak your nudes|blackmail)/i.test(lower)) {
      return createIncident(
        {
          category: 'harassment_threat',
          status: 'verified',
          severity: 'critical',
          confidence: 95,
          title: 'Severe Threat / Harassment Detected',
          summary: `Severe abusive or threatening language blocked during ${input.eventType}.`,
          target_user_id: actor?.id,
          target_label: actorLabel,
          evidence: [`Event: ${input.eventType}`, `Reported excerpt redacted to snippet: ${rawText.slice(0, 120)}`],
          recommended_action: 'Suspend or permanently ban threatening account.',
          consequences: 'Unchecked threats endanger user safety across communities.',
          auto_protection_taken: 'Content automatically blocked before public display.',
        },
        actor && !isVerifiedOwnerAccount(actor)
          ? {
              action_type: 'suspend_account',
              target_type: 'user',
              target_id: actor.id,
              target_label: actorLabel,
              severity: 'critical',
              summary: `Suspend ${actorLabel} for severe harassment/threat violation.`,
              reason: `Triggered safety classifier on ${input.eventType}.`,
              evidence: [`Event: ${input.eventType}`],
              consequences: 'Prevents account from posting or messaging other users.',
            }
          : undefined
      );
    }

    // 6. Ad or Job Reported by Community
    if (input.eventType === 'ad_reported' || input.eventType === 'job_reported') {
      return createIncident({
        category: 'fraud_scam',
        status: 'suspected',
        severity: 'medium',
        confidence: 72,
        title: `Community Report: ${input.eventType === 'ad_reported' ? 'Sponsored Ad' : 'Job Listing'}`,
        summary: `A user reported ${input.targetId} with details: ${rawText.slice(0, 180)}`,
        target_user_id: actor?.id,
        target_label: input.targetId || 'Reported Item',
        evidence: [`Reporter: ${actorLabel}`, `Details: ${rawText.slice(0, 200)}`],
        recommended_action: 'Inspect reported listing and pause/remove if policy violation confirmed.',
        consequences: 'Misleading ads or fake jobs erode trust in Global Trade and Verified Jobs.',
      });
    }

    // 7. High-Value Financial Anomaly
    if (input.eventType === 'payment_init' && Number(input.amountEj || 0) >= 5000) {
      return createIncident({
        category: 'operational_issue',
        status: 'suspected',
        severity: 'medium',
        confidence: 68,
        title: 'Large Financial Transaction Alert',
        summary: `${actorLabel} initiated a high-value checkout of ${Number(input.amountEj).toFixed(2)} EJ.`,
        target_user_id: actor?.id,
        target_label: actorLabel,
        evidence: [`Amount: ${input.amountEj} EJ`, `Details: ${rawText}`],
        recommended_action: 'Verify settlement ledger and ensure payment gateway confirmation matches.',
        consequences: 'Large rapid checkouts require treasury monitoring.',
      });
    }

    return null;
  }

  function runPlatformIntegrityScan() {
    let findings = 0;
    // Check jobs with >= 2 reports
    for (const j of db.jobs) {
      if (j.status !== 'removed' && Array.isArray(j.reports) && j.reports.length >= 2) {
        const exists = db.securityIncidents.some((s) => s.target_label === j.id && s.status !== 'resolved');
        if (!exists) {
          createIncident(
            {
              category: 'fraud_scam',
              status: 'verified',
              severity: 'high',
              confidence: 88,
              title: `Multiple Fraud Reports on Job: ${j.title}`,
              summary: `Job ${j.title} (${j.company}) accumulated ${j.reports.length} user scam reports.`,
              target_user_id: j.poster_id,
              target_label: j.id,
              evidence: j.reports.slice(-3).map((r: any) => `${r.reason} (${r.created_at})`),
              recommended_action: 'Approve job removal and inspect poster account.',
              consequences: 'Repeated scam reports indicate elevated risk to job seekers.',
            },
            {
              action_type: 'remove_job',
              target_type: 'job',
              target_id: j.id,
              target_label: `${j.title} (${j.company})`,
              severity: 'high',
              summary: `Remove heavily reported job "${j.title}".`,
              reason: `${j.reports.length} independent user reports received.`,
              evidence: j.reports.slice(-3).map((r: any) => r.reason),
              consequences: 'Listing hidden immediately from Verified Jobs Board.',
            }
          );
          findings++;
        }
      }
    }
    // Check disputed escrow orders
    for (const o of db.marketOrders) {
      if (o.escrow_status === 'disputed') {
        const exists = db.securityIncidents.some((s) => s.target_label === o.id && s.status !== 'resolved');
        if (!exists) {
          createIncident({
            category: 'operational_issue',
            status: 'verified',
            severity: 'medium',
            confidence: 85,
            title: `Marketplace Escrow Dispute: ${o.id}`,
            summary: `Buyer opened dispute on order ${o.id} (${Number(o.total_ejemma || 0).toFixed(2)} EJ).`,
            target_user_id: o.buyer_id,
            target_label: o.id,
            evidence: [`Reason: ${o.dispute_reason || 'Item issue'}`],
            recommended_action: 'Inspect seller shipping proof and either refund buyer or release escrow.',
            consequences: 'Funds remain safely locked in escrow pending owner resolution.',
          });
          findings++;
        }
      }
    }
    return findings;
  }

  function isThrottled(key: string): boolean {
    const exp = throttledTargets.get(key);
    if (!exp) return false;
    if (Date.now() > exp) {
      throttledTargets.delete(key);
      return false;
    }
    return true;
  }

  function executeApprovedAction(reqItem: AIActionRequestRecord, ownerUser: BasicAuthAccount) {
    const tId = reqItem.target_id;
    if (reqItem.action_type === 'permanent_ban' || reqItem.action_type === 'suspend_account') {
      const targetUser = db.users.find((u) => u.id === tId);
      if (targetUser) {
        if (isVerifiedOwnerAccount(targetUser)) {
          throw new Error('Cannot ban or suspend a protected META-MOON S.W Owner account.');
        }
        targetUser.accountStatus = reqItem.action_type === 'permanent_ban' ? 'banned' : 'suspended';
        if (reqItem.action_type === 'suspend_account') {
          targetUser.suspendUntil = new Date(Date.now() + 7 * 86400000).toISOString();
        }
      }
    } else if (reqItem.action_type === 'delete_account') {
      const idx = db.users.findIndex((u) => u.id === tId);
      if (idx >= 0) {
        if (isVerifiedOwnerAccount(db.users[idx])) {
          throw new Error('Cannot delete a protected META-MOON S.W Owner account.');
        }
        db.users.splice(idx, 1);
        delete db.profiles[tId];
      }
    } else if (reqItem.action_type === 'freeze_payout') {
      const wd = db.withdrawals.find((w) => w.id === tId);
      if (wd) wd.status = 'frozen_review';
    } else if (reqItem.action_type === 'remove_campaign') {
      const c = db.adCampaigns.find((x) => x.id === tId);
      if (c) {
        c.status = 'rejected';
        c.review_note = reqItem.decision_note || 'Removed via Owner AI Approval';
      }
    } else if (reqItem.action_type === 'remove_job') {
      const j = db.jobs.find((x) => x.id === tId);
      if (j) j.status = 'removed';
    } else if (reqItem.action_type === 'refund_order') {
      const o = db.marketOrders.find((x) => x.id === tId);
      if (o && o.escrow_status !== 'refunded') {
        o.escrow_status = 'refunded';
        const bp = getProfile(o.buyer_id);
        bp.ej_balance = Number(((bp.ej_balance || 0) + Number(o.total_ejemma || 0)).toFixed(2));
      }
    }
    if (reqItem.incident_id) {
      const inc = db.securityIncidents.find((s) => s.id === reqItem.incident_id);
      if (inc) {
        inc.status = 'resolved';
        inc.updated_at = new Date().toISOString();
      }
    }
    recordAuditLog(
      ownerUser.id,
      ownerUser.email,
      `ai_action_approved:${reqItem.action_type}`,
      reqItem.target_type,
      reqItem.target_id,
      reqItem.summary
    );
  }

  // ==================== OWNER COMMAND CENTRE ROUTES ====================

  app.get('/api/owner/command-centre', requireOwner, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const suspectedCount = db.securityIncidents.filter((s) => s.status === 'suspected').length;
    const verifiedCount = db.securityIncidents.filter((s) => s.status === 'verified').length;
    const pendingApprovals = db.aiActionRequests.filter((a) => a.status === 'pending' || a.status === 'info_requested');
    const historyApprovals = db.aiActionRequests.filter((a) => a.status === 'approved' || a.status === 'rejected');

    const totalAdsRevenue = db.adCampaigns.reduce((s, c) => s + Number(c.spent_ej || 0), 0);
    const totalAdWalletFloat = db.advertisers.reduce((s, a) => s + Number(a.ad_wallet_ej || 0), 0);

    const managedUsers = db.users.map((u) => {
      const p = db.profiles[u.id] || {};
      return {
        id: u.id,
        email: u.email,
        phone: u.phone,
        fullName: u.fullName,
        isOwner: isVerifiedOwnerAccount(u),
        role: isVerifiedOwnerAccount(u) ? 'owner' : 'member',
        accountStatus: u.accountStatus || 'active',
        ej_balance: Number(p.ej_balance || 0),
        createdAt: u.createdAt,
      };
    });

    res.json({
      ok: true,
      owner: { id: authUser.id, email: authUser.email, fullName: authUser.fullName },
      authorizedOwners: [...OWNER_EMAILS],
      summary: {
        usersCount: db.users.length,
        onlineUsers: getRealtimeStats().onlineUsers,
        connectedSockets: getRealtimeStats().connectedSockets,
        suspectedIncidents: suspectedCount,
        verifiedIncidents: verifiedCount,
        pendingApprovalsCount: pendingApprovals.length,
        pendingWithdrawalsCount: db.withdrawals.filter((w) => w.status === 'pending').length,
        pendingCampaignsCount: db.adCampaigns.filter((c) => c.status === 'pending_review').length,
        pendingBankPaymentsCount: db.paymentTransactions.filter((t) => t.status === 'pending_verification').length,
        disputedOrdersCount: db.marketOrders.filter((o) => o.escrow_status === 'disputed').length,
        totalAdsRevenueEj: Number(totalAdsRevenue.toFixed(2)),
        totalAdWalletFloatEj: Number(totalAdWalletFloat.toFixed(2)),
      },
      securityIncidents: db.securityIncidents.slice(0, 80),
      pendingApprovals,
      approvalHistory: historyApprovals.slice(0, 80),
      ownerAiMessages: db.ownerAiMessages.slice(-80),
      auditLogs: db.ownerAuditLogs.slice(0, 100),
      users: managedUsers,
      campaigns: db.adCampaigns,
      enquiries: db.adEnquiries,
      withdrawals: db.withdrawals.map((w) => ({ ...w, user_name: displayName(w.user_id) })),
      pendingPayments: db.paymentTransactions.filter((t) => t.status === 'pending_verification'),
      disputedOrders: db.marketOrders.filter((o) => o.escrow_status === 'disputed').map((o) => ({ ...o, buyer_name: displayName(o.buyer_id) })),
    });
  });

  app.post('/api/owner/security/scan', requireOwner, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const newFindings = runPlatformIntegrityScan();
    recordAuditLog(authUser.id, authUser.email, 'run_security_scan', 'platform', 'system', `Found ${newFindings} new integrity items`);
    saveDatabase();
    res.json({ ok: true, newFindings, incidents: db.securityIncidents.slice(0, 50) });
  });

  app.post('/api/owner/incidents/:id/status', requireOwner, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const inc = db.securityIncidents.find((s) => s.id === req.params.id);
    if (!inc) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    const next = String(req.body?.status || 'resolved');
    if (['suspected', 'verified', 'resolved', 'dismissed'].includes(next)) {
      inc.status = next as SecurityIncidentRecord['status'];
      inc.updated_at = new Date().toISOString();
      recordAuditLog(authUser.id, authUser.email, `incident_${next}`, 'incident', inc.id, inc.title);
      saveDatabase();
    }
    res.json({ ok: true, incident: inc });
  });

  app.post('/api/owner/ai-approvals/:id/decision', requireOwner, async (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const item = db.aiActionRequests.find((a) => a.id === req.params.id);
    if (!item) {
      res.status(404).json({ error: 'Approval request not found.' });
      return;
    }
    const decision = String(req.body?.decision || '').toLowerCase();
    const note = String(req.body?.note || '').trim().slice(0, 500);

    if (decision === 'request_info') {
      item.status = 'info_requested';
      item.decision_note = note || 'Owner requested deeper forensic investigation';

      let brief = `Forensic Breakdown for ${item.target_label} (${item.action_type}):\n- Risk Category: ${item.severity.toUpperCase()}\n- Evidence Logged: ${item.evidence.join(' | ') || 'Automated rule match'}\n- Impact if Approved: ${item.consequences}`;
      const apiKey = String(process.env.GEMINI_API_KEY || '').trim();
      if (apiKey && apiKey !== 'MY_GEMINI_API_KEY') {
        try {
          const ai = new GoogleGenAI({ apiKey, httpOptions: { headers: { 'User-Agent': 'aistudio-build' } } });
          const r = await ai.models.generateContent({
            model: String(process.env.GEMINI_MODEL || 'gemini-2.5-flash'),
            contents: `You are META-MOON AI Security Officer briefing the platform owners. Provide a concise 4-bullet forensic risk analysis (without inventing facts) for this action request:\nAction: ${item.action_type}\nTarget: ${item.target_label}\nReason: ${item.reason}\nEvidence: ${item.evidence.join('; ')}\nOwner question/note: ${note || 'Explain risk and alternatives.'}`,
          });
          if (r.text) brief = String(r.text).trim();
        } catch {
          // keep factual forensic summary
        }
      }
      item.ai_forensic_brief = brief;
      const aiMsg: OwnerAiMessageRecord = {
        id: generateAuditId('oai'),
        sender_role: 'ai',
        sender_id: 'metamoon-ai-security',
        sender_email: 'ai-security@metamoon.sw',
        sender_name: 'META-MOON AI Security Officer',
        content: `Forensic Info on ${item.target_label}:\n${brief}`,
        approval_id: item.id,
        created_at: new Date().toISOString(),
      };
      db.ownerAiMessages.push(aiMsg);
      recordAuditLog(authUser.id, authUser.email, 'ai_action_request_info', item.target_type, item.target_id, note || 'Requested more details');
      saveDatabase();
      pushToOwners('owner:ai_message', aiMsg);
      res.json({ ok: true, approval: item, aiMessage: aiMsg });
      return;
    }

    if (decision === 'approve') {
      try {
        executeApprovedAction(item, authUser);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Execution blocked.' });
        return;
      }
      item.status = 'approved';
      item.decided_by = authUser.email;
      item.decision_note = note || `Approved by ${authUser.email}`;
      item.decided_at = new Date().toISOString();
      const noticeMsg: OwnerAiMessageRecord = {
        id: generateAuditId('oai'),
        sender_role: 'ai',
        sender_id: 'metamoon-ai-security',
        sender_email: 'ai-security@metamoon.sw',
        sender_name: 'META-MOON AI Security Officer',
        content: `✅ Action APPROVED by ${authUser.email}: ${item.action_type} executed on ${item.target_label}.`,
        approval_id: item.id,
        created_at: item.decided_at,
      };
      db.ownerAiMessages.push(noticeMsg);
      saveDatabase();
      pushToOwners('owner:ai_message', noticeMsg);
      res.json({ ok: true, approval: item });
      return;
    }

    if (decision === 'reject') {
      item.status = 'rejected';
      item.decided_by = authUser.email;
      item.decision_note = note || `Rejected by ${authUser.email}`;
      item.decided_at = new Date().toISOString();
      if (item.incident_id) {
        const inc = db.securityIncidents.find((s) => s.id === item.incident_id);
        if (inc) {
          inc.status = 'dismissed';
          inc.updated_at = item.decided_at;
        }
      }
      recordAuditLog(authUser.id, authUser.email, `ai_action_rejected:${item.action_type}`, item.target_type, item.target_id, item.decision_note);
      const noticeMsg: OwnerAiMessageRecord = {
        id: generateAuditId('oai'),
        sender_role: 'ai',
        sender_id: 'metamoon-ai-security',
        sender_email: 'ai-security@metamoon.sw',
        sender_name: 'META-MOON AI Security Officer',
        content: `🚫 Action REJECTED by ${authUser.email}: ${item.action_type} on ${item.target_label} was cancelled. No permanent change made.`,
        approval_id: item.id,
        created_at: item.decided_at,
      };
      db.ownerAiMessages.push(noticeMsg);
      saveDatabase();
      pushToOwners('owner:ai_message', noticeMsg);
      res.json({ ok: true, approval: item });
      return;
    }

    res.status(400).json({ error: 'Decision must be approve, reject, or request_info.' });
  });

  app.get('/api/owner/ai-channel', requireOwner, (_req: Request, res: Response) => {
    res.json({ ok: true, messages: db.ownerAiMessages.slice(-80) });
  });

  app.post('/api/owner/ai-channel', requireOwner, async (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const text = String(req.body?.message || '').trim().slice(0, 3000);
    if (!text) {
      res.status(400).json({ error: 'Message text required.' });
      return;
    }
    const ownerMsg: OwnerAiMessageRecord = {
      id: generateAuditId('oai'),
      sender_role: 'owner',
      sender_id: authUser.id,
      sender_email: authUser.email,
      sender_name: authUser.fullName || authUser.email,
      content: text,
      created_at: new Date().toISOString(),
    };
    db.ownerAiMessages.push(ownerMsg);
    pushToOwners('owner:ai_message', ownerMsg);

    const contextSummary = [
      `Platform Users: ${db.users.length}`,
      `Suspected Incidents: ${db.securityIncidents.filter((s) => s.status === 'suspected').length}`,
      `Verified Incidents: ${db.securityIncidents.filter((s) => s.status === 'verified').length}`,
      `Pending Owner Approvals: ${db.aiActionRequests.filter((a) => a.status === 'pending' || a.status === 'info_requested').length}`,
      `Pending Ad Campaigns: ${db.adCampaigns.filter((c) => c.status === 'pending_review').length}`,
      `Pending Withdrawals: ${db.withdrawals.filter((w) => w.status === 'pending').length}`,
      `Disputed Orders: ${db.marketOrders.filter((o) => o.escrow_status === 'disputed').length}`,
      `Notice: E2EE chat contents are strictly inaccessible and excluded.`,
    ].join('\n');

    let aiReply = '';
    const apiKey = String(process.env.GEMINI_API_KEY || '').trim();
    if (apiKey && apiKey !== 'MY_GEMINI_API_KEY') {
      try {
        const ai = new GoogleGenAI({ apiKey, httpOptions: { headers: { 'User-Agent': 'aistudio-build' } } });
        const resp = await ai.models.generateContent({
          model: String(process.env.GEMINI_MODEL || 'gemini-2.5-flash'),
          contents: `You are META-MOON AI Security & Operations Officer communicating privately with the 3 verified owners (${OWNER_EMAILS.join(', ')}). Never claim to read end-to-end encrypted messages. Provide clear, actionable operational answers based strictly on live platform context below.\n\nLIVE CONTEXT:\n${contextSummary}\n\nOWNER (${authUser.email}) SAYS:\n${text}`,
        });
        aiReply = String(resp.text || '').trim();
      } catch {
        aiReply = '';
      }
    }

    if (!aiReply) {
      aiReply = `Briefing for ${authUser.email} (GEMINI_API_KEY not configured for generative reply; reporting exact live metrics):\n${contextSummary}`;
    }

    const aiMsg: OwnerAiMessageRecord = {
      id: generateAuditId('oai'),
      sender_role: 'ai',
      sender_id: 'metamoon-ai-security',
      sender_email: 'ai-security@metamoon.sw',
      sender_name: 'META-MOON AI Security Officer',
      content: aiReply,
      created_at: new Date().toISOString(),
    };
    db.ownerAiMessages.push(aiMsg);
    if (db.ownerAiMessages.length > 300) db.ownerAiMessages.splice(0, db.ownerAiMessages.length - 300);
    saveDatabase();
    pushToOwners('owner:ai_message', aiMsg);
    res.json({ ok: true, ownerMessage: ownerMsg, aiMessage: aiMsg });
  });

  app.post('/api/owner/users/:userId/action', requireOwner, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const target = db.users.find((u) => u.id === req.params.userId);
    if (!target) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    if (isVerifiedOwnerAccount(target)) {
      res.status(403).json({ error: 'Protected owner accounts cannot be suspended, banned, or demoted.' });
      return;
    }
    const action = String(req.body?.action || '').toLowerCase();
    if (action === 'suspend') {
      target.accountStatus = 'suspended';
      target.suspendUntil = new Date(Date.now() + 7 * 86400000).toISOString();
    } else if (action === 'ban') {
      target.accountStatus = 'banned';
    } else if (action === 'restore' || action === 'activate') {
      target.accountStatus = 'active';
      delete target.suspendUntil;
    } else {
      res.status(400).json({ error: 'Invalid user action.' });
      return;
    }
    recordAuditLog(authUser.id, authUser.email, `owner_user_${action}`, 'user', target.id, target.email || target.fullName);
    saveDatabase();
    res.json({ ok: true, user: { id: target.id, accountStatus: target.accountStatus } });
  });

  app.patch('/api/owner/ads/:id/decision', requireOwner, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const camp = db.adCampaigns.find((c) => c.id === req.params.id);
    if (!camp) {
      res.status(404).json({ error: 'Campaign not found.' });
      return;
    }
    const decision = String(req.body?.decision || 'active');
    const note = String(req.body?.note || '').slice(0, 300);
    camp.status = decision === 'rejected' ? 'rejected' : 'active';
    camp.review_note = note || `Reviewed by ${authUser.email}`;
    camp.updated_at = new Date().toISOString();
    recordAuditLog(authUser.id, authUser.email, `ad_campaign_${camp.status}`, 'campaign', camp.id, camp.title);
    saveDatabase();
    res.json({ ok: true, campaign: camp });
  });

  app.patch('/api/owner/enquiries/:id/status', requireOwner, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const eq = db.adEnquiries.find((e) => e.id === req.params.id);
    if (!eq) {
      res.status(404).json({ error: 'Enquiry not found.' });
      return;
    }
    eq.status = String(req.body?.status || 'contacted') as any;
    recordAuditLog(authUser.id, authUser.email, `ad_enquiry_${eq.status}`, 'ad_enquiry', eq.id, eq.business_name);
    saveDatabase();
    res.json({ ok: true, enquiry: eq });
  });

  app.patch('/api/owner/withdrawals/:id/decision', requireOwner, (req: Request, res: Response) => {
    const authUser = (req as Request & { authUser?: BasicAuthAccount }).authUser!;
    const wd = db.withdrawals.find((w) => w.id === req.params.id);
    if (!wd) {
      res.status(404).json({ error: 'Withdrawal not found.' });
      return;
    }
    if (wd.status !== 'pending' && wd.status !== 'frozen_review') {
      res.status(400).json({ error: `Withdrawal already ${wd.status}.` });
      return;
    }
    const next = String(req.body?.decision || 'completed');
    if (next === 'rejected') {
      wd.status = 'rejected';
      const prof = getProfile(wd.user_id);
      prof.ej_balance = Number(((prof.ej_balance || 0) + Number(wd.amount_ejemma || 0)).toFixed(2));
    } else if (next === 'approved') {
      wd.status = 'approved';
    } else {
      wd.status = 'completed';
    }
    recordAuditLog(authUser.id, authUser.email, `withdrawal_${wd.status}`, 'withdrawal', wd.id, `${wd.amount_ejemma} EJ`);
    saveDatabase();
    res.json({ ok: true, withdrawal: wd });
  });

  return {
    analyzeSecurityEvent,
    runPlatformIntegrityScan,
    recordAuditLog,
    isThrottled,
  };
}
