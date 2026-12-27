import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Env } from '../config/env.js';

@Injectable()
export class MailService {
  private readonly log = new Logger(MailService.name);

  constructor(private readonly config: ConfigService<Env, true>) {}

  async send(to: string, subject: string, text: string): Promise<void> {
    if (this.config.get('MAIL_DRY_RUN', { infer: true })) {
      this.log.warn(`[DRY RUN] ke ${to} | ${subject}\n${text}`);
      return;
    }

    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.config.get('RESEND_API_KEY', { infer: true })}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: this.config.get('MAIL_FROM', { infer: true }),
        to: [to], // JSON, bukan header: tidak ada celah header injection
        subject,
        text, // teks polos: tidak ada HTML yang bisa disusupi
      }),
      signal: AbortSignal.timeout(8_000),
    });

    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { name?: string };
      // Hanya status dan jenis error. Isi lengkap bisa memuat alamat email
      throw new Error(`Resend menolak: ${res.status} ${err.name ?? ''}`.trim());
    }
  }
}
