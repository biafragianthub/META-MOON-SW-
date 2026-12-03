import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

export const OWNER_EMAILS = [
  'biafra.gianthub@gmail.com',
  'kchigozie37@gmail.com',
  'chigosbestupdate@gmail.com',
  'jochigos@gmail.com',
] as const;

export const OWNER_EMAIL_SET = new Set<string>(OWNER_EMAILS);

export interface BasicAuthAccount {
  id: string;
  email: string;
  phone?: string;
  fullName: string;
  role: 'admin' | 'member';
  accountStatus?: 'active' | 'suspended' | 'banned';
  suspendUntil?: string;
  createdAt: string;
}

export function normalizeEmail(email: unknown): string {
  return String(email || '').trim().toLowerCase();
}

export function isOwnerEmail(email: unknown): boolean {
  const clean = normalizeEmail(email);
  return Boolean(clean && OWNER_EMAIL_SET.has(clean));
}

export function isVerifiedOwnerAccount(user?: BasicAuthAccount | null): boolean {
  if (!user) return false;
  return isOwnerEmail(user.email);
}

/**
 * Prevent ordinary accounts from retaining elevated admin/owner role values.
 */
export function enforceStrictRoleForUser(user: BasicAuthAccount): 'admin' | 'member' {
  return isOwnerEmail(user.email) ? 'admin' : 'member';
}

export const PROTECTED_SOURCE_PATHS = new Set<string>([
  '/meta-moon-sw-deployment.zip',
  '/meta-moon-sw-complete-project.zip',
  '/meta-moon-sw-updated.html',
  '/meta-moon-sw.html',
  '/server.ts',
  '/supabase_migration.sql',
]);

export function isProtectedSourceRequestPath(pathname: string): boolean {
  const lower = String(pathname || '').trim().toLowerCase();
  if (PROTECTED_SOURCE_PATHS.has(lower)) return true;
  if (lower.startsWith('/private-exports/')) return true;
  if (lower.startsWith('/meta-moon-sw-deployment/')) return true;
  if (lower.startsWith('/src/server/')) return true;
  return false;
}

export function createOwnerGuard(
  resolveUser: (req: Request) => Promise<{ user: BasicAuthAccount; isSupabase: boolean } | null>
) {
  return async function requireOwner(req: Request, res: Response, next: NextFunction): Promise<void> {
    const resolved = await resolveUser(req);
    if (!resolved) {
      res.status(401).json({
        error: 'Authentication required. Only authorized META-MOON S.W owners can access this resource.',
      });
      return;
    }
    if (!isVerifiedOwnerAccount(resolved.user)) {
      res.status(403).json({
        error: 'Forbidden: Restricted strictly to the three authorized META-MOON S.W owner accounts.',
      });
      return;
    }
    (req as Request & { authUser?: BasicAuthAccount; isSupabaseSession?: boolean }).authUser = resolved.user;
    (req as Request & { authUser?: BasicAuthAccount; isSupabaseSession?: boolean }).isSupabaseSession =
      resolved.isSupabase;
    next();
  };
}

export function generateAuditId(prefix = 'aud'): string {
  return `${prefix}-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
}
