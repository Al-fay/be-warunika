import { Inject, Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { and, eq, gt, lt, sql } from 'drizzle-orm';
import { createHmac, randomInt, timingSafeEqual } from 'node:crypto';
import type { Env } from '../config/env.js';
import { DB, type Database } from '../db/db.module.js';
import { otps, type OtpPurpose } from '../db/schema.js';
import { MailService } from './mail.service.js';

const TTL_MS = 10 * 60_000;
const COOLDOWN_MS = 60_000;
const MAX_ATTEMPTS = 5;

const COPY: Record<OtpPurpose, { subject: string; lead: string }> = {
  login: {
    subject: 'Kode masuk Warunika',
    lead: 'Kode untuk masuk ke Warunika',
  },
  reset_password: {
    subject: 'Kode atur ulang password Warunika',
    lead: 'Kode untuk mengatur ulang password Warunika',
  },
  verify_email: {
    subject: 'Kode verifikasi email Warunika',
    lead: 'Kode untuk memverifikasi email akun Warunika',
  },
};

@Injectable()
export class OtpService {
  private readonly log = new Logger(OtpService.name);

  constructor(
    @Inject(DB) private readonly db: Database,
    private readonly mail: MailService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  // HMAC berkunci, bukan hash biasa: 6 digit cuma sejuta kemungkinan,
  // hash tanpa kunci terbongkar dalam sekejap kalau tabelnya bocor
  private hash(email: string, purpose: OtpPurpose, code: string): string {
    return createHmac(
      'sha256',
      this.config.get('OTP_HMAC_SECRET', { infer: true }),
    )
      .update(`${purpose}:${email}:${code}`)
      .digest('hex');
  }

  /** Respons ke pemanggil sama persis, [userExists] true atau false */
  async request(
    email: string,
    purpose: OtpPurpose,
    userExists: boolean,
  ): Promise<void> {
    const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
    const codeHash = this.hash(email, purpose, code);
    // ponytail: email tak terdaftar selesai ~2 ms lebih cepat (tanpa INSERT). Terukur
    // hanya secara statistik, dan dibatasi throttler. Upgrade: INSERT palsu ke tabel kosong
    if (!userExists) return;

    const now = Date.now();
    const expiresAt = new Date(now + TTL_MS);

    // Satu perintah: buat baru, atau ganti kode lama HANYA kalau jeda 60 detik sudah lewat
    const saved = await this.db
      .insert(otps)
      .values({ email, purpose, codeHash, expiresAt })
      .onConflictDoUpdate({
        target: [otps.email, otps.purpose],
        set: { codeHash, attempts: 0, expiresAt, createdAt: new Date(now) },
        setWhere: lt(otps.createdAt, new Date(now - COOLDOWN_MS)),
      })
      .returning({ id: otps.id });

    if (saved.length === 0) return; // masih dalam jeda: diam-diam diabaikan

    // Tidak di-await: waktu respons tidak bergantung pada Resend
    void this.mail
      .send(
        email,
        COPY[purpose].subject,
        `${COPY[purpose].lead}: ${code}\n\n` +
          'Berlaku 10 menit. Jangan bagikan kode ini ke siapa pun, termasuk yang ' +
          'mengaku dari Warunika. Abaikan email ini kalau kamu tidak memintanya.',
      )
      .catch((e: Error) => this.log.error(`Gagal mengirim OTP: ${e.message}`));
  }

  /** true kalau kode benar. Kode benar langsung dihapus (sekali pakai) */
  async verify(
    email: string,
    purpose: OtpPurpose,
    code: string,
  ): Promise<boolean> {
    const given = Buffer.from(this.hash(email, purpose, code), 'hex');

    // Percobaan dihitung DULU dan atomik, baru dibandingkan: permintaan paralel
    // tidak bisa menebak lebih dari MAX_ATTEMPTS kali per kode
    const [row] = await this.db
      .update(otps)
      .set({ attempts: sql`${otps.attempts} + 1` })
      .where(
        and(
          eq(otps.email, email),
          eq(otps.purpose, purpose),
          gt(otps.expiresAt, new Date()),
          lt(otps.attempts, MAX_ATTEMPTS),
        ),
      )
      .returning();

    if (!row) return false;
    if (!timingSafeEqual(Buffer.from(row.codeHash, 'hex'), given)) return false;

    // Dua permintaan dengan kode benar yang sama: hanya satu yang berhasil menghapus
    const gone = await this.db
      .delete(otps)
      .where(eq(otps.id, row.id))
      .returning({ id: otps.id });
    return gone.length === 1;
  }
}
