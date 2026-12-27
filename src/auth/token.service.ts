import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { createHash, randomBytes } from 'node:crypto';
import type { Env } from '../config/env.js';
import type { UserRole } from '../db/schema.js';

export type AccessPayload = {
  sub: string; // id pengguna
  role: UserRole;
  storeId: string;
  iat: number;
  exp: number;
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ROLES: readonly string[] = ['owner', 'cashier'];

@Injectable()
export class TokenService {
  readonly accessTtlSeconds: number;
  private readonly refreshTtlMs: number;

  constructor(
    private readonly jwt: JwtService,
    config: ConfigService<Env, true>,
  ) {
    this.accessTtlSeconds = config.get('ACCESS_TOKEN_TTL_SECONDS', {
      infer: true,
    });
    this.refreshTtlMs =
      config.get('REFRESH_TOKEN_TTL_DAYS', { infer: true }) * 86_400_000;
  }

  // Isi JWT hanya dikodekan, TIDAK dienkripsi: siapa pun bisa membacanya.
  // Karena itu hanya id, peran, dan id toko. Tidak ada email atau data pribadi
  signAccess(user: {
    id: string;
    role: UserRole;
    storeId: string;
  }): Promise<string> {
    return this.jwt.signAsync(
      { role: user.role, storeId: user.storeId },
      { subject: user.id, expiresIn: this.accessTtlSeconds },
    );
  }

  async verifyAccess(token: string): Promise<AccessPayload> {
    // Tanda tangan, kedaluwarsa, issuer, audience, dan algoritma (HS256 saja)
    // diperiksa di sini. Konfigurasinya ada di AuthModule
    const p = await this.jwt.verifyAsync<AccessPayload>(token);

    // Pagar kedua: bentuk isinya juga harus benar
    if (
      typeof p.sub !== 'string' ||
      !UUID.test(p.sub) ||
      typeof p.storeId !== 'string' ||
      !UUID.test(p.storeId) ||
      typeof p.role !== 'string' ||
      !ROLES.includes(p.role)
    ) {
      throw new Error('Isi token tidak sah');
    }
    return p;
  }

  /** 48 byte acak = 64 karakter URL-safe. Ini yang dikirim ke aplikasi */
  static newRefreshToken(): string {
    return randomBytes(48).toString('base64url');
  }

  /**
   * Yang disimpan di database hanya hash-nya. SHA-256 cukup (tidak perlu bcrypt)
   * karena token ini acak 384 bit, bukan kata sandi buatan manusia
   */
  static hashRefreshToken(token: string): string {
    return createHash('sha256').update(token).digest('hex');
  }

  refreshExpiry(): Date {
    return new Date(Date.now() + this.refreshTtlMs);
  }
}
