import type { Server as HttpServer } from 'node:http';
import type { IncomingMessage } from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import type { BasicAuthAccount } from './owners.ts';
import { isVerifiedOwnerAccount } from './owners.ts';

export interface RealtimeClient {
  ws: WebSocket;
  userId: string;
  email: string;
  isOwner: boolean;
  connectedAt: number;
  activeConversationId?: string;
}

export interface RealtimeHub {
  wss: WebSocketServer;
  pushToUser: (userId: string, event: string, data: unknown) => void;
  pushToUsers: (userIds: string[], event: string, data: unknown, exceptUserId?: string) => void;
  pushToOwners: (event: string, data: unknown) => void;
  getOnlineUserIds: () => string[];
  isUserOnline: (userId: string) => boolean;
  getStats: () => { connectedSockets: number; onlineUsers: number };
}

export function attachMessengerRealtimeServer(
  httpServer: HttpServer,
  resolveToken: (token: string) => Promise<{ user: BasicAuthAccount; isSupabase: boolean } | null>,
  onClientEvent?: (client: RealtimeClient, payload: Record<string, unknown>, hub: RealtimeHub) => void
): RealtimeHub {
  const wss = new WebSocketServer({ noServer: true });
  const clientsByUser = new Map<string, Set<RealtimeClient>>();

  const removeClient = (client: RealtimeClient) => {
    const bucket = clientsByUser.get(client.userId);
    if (!bucket) return;
    bucket.delete(client);
    if (bucket.size === 0) {
      clientsByUser.delete(client.userId);
      // Broadcast offline presence
      broadcastPresence(client.userId, false);
    }
  };

  const broadcastPresence = (userId: string, online: boolean) => {
    const msg = JSON.stringify({ event: 'presence:update', data: { userId, online, ts: Date.now() } });
    for (const set of clientsByUser.values()) {
      for (const c of set) {
        if (c.ws.readyState === WebSocket.OPEN) {
          c.ws.send(msg);
        }
      }
    }
  };

  const hub: RealtimeHub = {
    wss,
    pushToUser(userId: string, event: string, data: unknown) {
      const bucket = clientsByUser.get(userId);
      if (!bucket) return;
      const frame = JSON.stringify({ event, data, ts: Date.now() });
      for (const c of bucket) {
        if (c.ws.readyState === WebSocket.OPEN) {
          c.ws.send(frame);
        }
      }
    },
    pushToUsers(userIds: string[], event: string, data: unknown, exceptUserId?: string) {
      const frame = JSON.stringify({ event, data, ts: Date.now() });
      const seen = new Set<string>();
      for (const uid of userIds) {
        if (!uid || uid === exceptUserId || seen.has(uid)) continue;
        seen.add(uid);
        const bucket = clientsByUser.get(uid);
        if (!bucket) continue;
        for (const c of bucket) {
          if (c.ws.readyState === WebSocket.OPEN) {
            c.ws.send(frame);
          }
        }
      }
    },
    pushToOwners(event: string, data: unknown) {
      const frame = JSON.stringify({ event, data, ts: Date.now() });
      for (const set of clientsByUser.values()) {
        for (const c of set) {
          if (c.isOwner && c.ws.readyState === WebSocket.OPEN) {
            c.ws.send(frame);
          }
        }
      }
    },
    getOnlineUserIds() {
      return Array.from(clientsByUser.keys());
    },
    isUserOnline(userId: string) {
      const bucket = clientsByUser.get(userId);
      return Boolean(bucket && bucket.size > 0);
    },
    getStats() {
      let connectedSockets = 0;
      for (const set of clientsByUser.values()) connectedSockets += set.size;
      return { connectedSockets, onlineUsers: clientsByUser.size };
    },
  };

  httpServer.on('upgrade', async (req: IncomingMessage, socket, head) => {
    try {
      const rawUrl = req.url || '/';
      const parsed = new URL(rawUrl, 'http://localhost');
      if (parsed.pathname !== '/ws/messenger') {
        socket.destroy();
        return;
      }
      const token =
        parsed.searchParams.get('token') ||
        String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
      const resolved = token ? await resolveToken(token) : null;
      if (!resolved) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        const client: RealtimeClient = {
          ws,
          userId: resolved.user.id,
          email: resolved.user.email,
          isOwner: isVerifiedOwnerAccount(resolved.user),
          connectedAt: Date.now(),
        };
        let bucket = clientsByUser.get(client.userId);
        const wasOffline = !bucket || bucket.size === 0;
        if (!bucket) {
          bucket = new Set();
          clientsByUser.set(client.userId, bucket);
        }
        bucket.add(client);

        ws.send(
          JSON.stringify({
            event: 'connected',
            data: {
              userId: client.userId,
              onlineUserIds: hub.getOnlineUserIds(),
              isOwner: client.isOwner,
            },
            ts: Date.now(),
          })
        );

        if (wasOffline) {
          broadcastPresence(client.userId, true);
        }

        ws.on('message', (raw) => {
          try {
            const msg = JSON.parse(String(raw)) as Record<string, unknown>;
            if (msg?.event === 'ping') {
              ws.send(JSON.stringify({ event: 'pong', ts: Date.now() }));
              return;
            }
            if (onClientEvent) onClientEvent(client, msg, hub);
          } catch {
            // ignore malformed JSON frames
          }
        });

        ws.on('close', () => removeClient(client));
        ws.on('error', () => removeClient(client));
      });
    } catch {
      socket.destroy();
    }
  });

  return hub;
}
