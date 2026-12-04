import webpush from 'web-push';
import type { CollarDB } from './db.js';
import { isAllowedPushEndpoint } from './security.js';

export class PushService {
  public readonly publicKey: string;
  private readonly enabled: boolean;

  constructor(
    private readonly db: CollarDB,
    private readonly allowedHostPatterns: string[]
  ) {
    let publicKey = process.env.VAPID_PUBLIC_KEY;
    let privateKey = process.env.VAPID_PRIVATE_KEY;
    const subject = process.env.VAPID_SUBJECT || 'mailto:collar@localhost';

    if (!publicKey || !privateKey) {
      publicKey = db.getConfig('vapid_public_key');
      privateKey = db.getConfig('vapid_private_key');
    }

    if (!publicKey || !privateKey) {
      const keys = webpush.generateVAPIDKeys();
      publicKey = keys.publicKey;
      privateKey = keys.privateKey;
      db.setConfig('vapid_public_key', publicKey);
      db.setConfig('vapid_private_key', privateKey);
    }

    this.publicKey = publicKey;
    try {
      webpush.setVapidDetails(subject, publicKey, privateKey);
      this.enabled = true;
    } catch {
      this.enabled = false;
    }
  }

  async notifyRoom(
    roomId: string,
    messageId: string,
    envelope?: { iv: string; ciphertext: string; senderPubKey: string; signature: string },
    excludeDeviceId?: string
  ): Promise<void> {
    if (!this.enabled) return;
    const subs = this.db
      .getPushSubscriptions(roomId)
      .filter((s) => !excludeDeviceId || s.device_id !== excludeDeviceId)
      .filter((s) => {
        // Defense in depth: never deliver to a non-allowlisted endpoint, even if one predates validation.
        if (isAllowedPushEndpoint(s.endpoint, this.allowedHostPatterns)) return true;
        this.db.deletePushSubscription(roomId, s.endpoint);
        return false;
      });
    if (subs.length === 0) return;

    // Never include plaintext in push payloads; optionally include the E2EE ciphertext envelope
    // (when small enough for Web Push's 4KB limit) so the Service Worker can decrypt locally.
    const includeEnvelope = Boolean(envelope && envelope.ciphertext.length <= 2600);
    const payload = JSON.stringify({
      type: 'collar_message',
      roomId,
      messageId,
      timestamp: Date.now(),
      ...(includeEnvelope ? { envelope } : {}),
    });

    await Promise.allSettled(
      subs.map(async (sub) => {
        try {
          await webpush.sendNotification(
            {
              endpoint: sub.endpoint,
              keys: { p256dh: sub.p256dh, auth: sub.auth },
            },
            payload,
            { TTL: 3600 }
          );
        } catch (err: unknown) {
          const statusCode = (err as { statusCode?: number })?.statusCode;
          if (statusCode === 404 || statusCode === 410) {
            this.db.deletePushSubscription(roomId, sub.endpoint);
          }
        }
      })
    );
  }
}
