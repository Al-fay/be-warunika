import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { OAuth2Client } from 'google-auth-library';
import type { Env } from '../config/env.js';

export type GoogleProfile = { sub: string; email: string; name: string };

@Injectable()
export class GoogleService {
  private readonly client = new OAuth2Client();
  private readonly audiences: string[];

  constructor(config: ConfigService<Env, true>) {
    this.audiences = config.get('GOOGLE_CLIENT_IDS', { infer: true });
  }

  get enabled(): boolean {
    return this.audiences.length > 0;
  }

  /** Melempar error bila token tidak sah. Semua pemeriksaan keamanan ada di sini */
  async verify(idToken: string): Promise<GoogleProfile> {
    // Memeriksa tanda tangan Google, kedaluwarsa, penerbit (accounts.google.com),
    // dan bahwa token ini DITERBITKAN UNTUK aplikasi kita (audience)
    const ticket = await this.client.verifyIdToken({
      idToken,
      audience: this.audiences,
    });
    const p = ticket.getPayload();

    // Email yang belum diverifikasi Google tidak bisa dijadikan bukti kepemilikan
    if (!p?.sub || !p.email || p.email_verified !== true) {
      throw new Error('Akun Google tanpa email terverifikasi');
    }
    return {
      sub: p.sub,
      email: p.email.trim().toLowerCase(),
      name: p.name ?? '',
    };
  }
}
