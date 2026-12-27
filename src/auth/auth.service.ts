import {
  BadRequestException,
  ConflictException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { and, count, eq, gt, isNull, max, min } from 'drizzle-orm';
import { createHmac, randomUUID } from 'node:crypto';
import type { ClientInfo } from '../common/client.decorator.js';
import { isUniqueViolation } from '../common/db-errors.js';
import type { Env } from '../config/env.js';
import { DB, type Database } from '../db/db.module.js';
import { authEvents, sessions, stores, users } from '../db/schema.js';
import type { AuthEventType, User } from '../db/schema.js';
import type { LoginDto } from './dto/login.dto.js';
import type { RegisterDto } from './dto/register.dto.js';
import { PasswordService } from './password.service.js';
import { TokenService } from './token.service.js';
import type { OtpPurpose } from '../db/schema.js';
import type { OtpLoginDto } from './dto/otp-login.dto.js';
import { OtpService } from './otp.service.js';

// Pesan SATU untuk semua jenis kegagalan login
const LOGIN_FAILED = 'Email atau password salah';

// Penguncian bertahap
const FAIL_WINDOW_MS = 30 * 60_000; // kegagalan dihitung 30 menit ke belakang
const FREE_ATTEMPTS = 5; // 5 kegagalan pertama tidak dikunci
const MAX_LOCK_MS = 30 * 60_000;

const INVALID_REFRESH = 'Sesi tidak valid. Silakan masuk lagi.';
const MAX_SESSION_MS = 90 * 86_400_000;

// Transaksi Drizzle punya tipe sendiri. Union ini menerima keduanya
type Executor =
  Database | Parameters<Parameters<Database['transaction']>[0]>[0];

type PublicUser = Pick<User, 'id' | 'name' | 'email' | 'role' | 'storeId'> & {
  storeName: string;
};

export type AuthResult = {
  tokenType: 'Bearer';
  accessToken: string;
  expiresIn: number; // detik
  refreshToken: string;
  user: PublicUser;
};

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  constructor(
    @Inject(DB) private readonly db: Database,
    private readonly passwords: PasswordService,
    private readonly tokens: TokenService,
    private readonly otp: OtpService,
    private readonly config: ConfigService<Env, true>,
  ) {}

  // HMAC (bukan hash biasa): email yang dicoba tidak bisa ditebak balik
  // dari tabel auth_events oleh orang yang memegang database saja
  private emailHash(email: string): string {
    return createHmac(
      'sha256',
      this.config.get('AUDIT_HMAC_SECRET', { infer: true }),
    )
      .update(email)
      .digest('hex');
  }

  private async record(
    type: AuthEventType,
    meta: ClientInfo,
    extra: { userId?: string; emailHash?: string } = {},
  ): Promise<void> {
    try {
      await this.db.insert(authEvents).values({
        type,
        userId: extra.userId ?? null,
        emailHash: extra.emailHash ?? null,
        ip: meta.ip,
        userAgent: meta.userAgent,
      });
    } catch (e) {
      // Gagal mencatat tidak boleh menggagalkan login
      this.logger.warn(
        `Gagal mencatat kejadian ${type}: ${(e as Error).message}`,
      );
    }
  }

  /** Sisa waktu kunci dalam milidetik. 0 = tidak terkunci */
  private async lockRemainingMs(emailHash: string): Promise<number> {
    const windowStart = new Date(Date.now() - FAIL_WINDOW_MS);

    // Login berhasil terakhir mengosongkan hitungan
    const [ok] = await this.db
      .select({ at: max(authEvents.createdAt) })
      .from(authEvents)
      .where(
        and(
          eq(authEvents.emailHash, emailHash),
          eq(authEvents.type, 'login_success'),
        ),
      );

    const from = ok?.at && ok.at > windowStart ? ok.at : windowStart;

    const [fails] = await this.db
      .select({ n: count(), last: max(authEvents.createdAt) })
      .from(authEvents)
      .where(
        and(
          eq(authEvents.emailHash, emailHash),
          eq(authEvents.type, 'login_failed'),
          gt(authEvents.createdAt, from),
        ),
      );

    const n = Number(fails?.n ?? 0);
    if (n < FREE_ATTEMPTS || !fails?.last) return 0;

    // 5 gagal: 1 menit, 6: 2 menit, 7: 4 menit ... maksimal 30 menit
    const wait = Math.min(60_000 * 2 ** (n - FREE_ATTEMPTS), MAX_LOCK_MS);
    return Math.max(0, fails.last.getTime() + wait - Date.now());
  }

  private async issue(
    executor: Executor,
    user: Pick<User, 'id' | 'name' | 'email' | 'role' | 'storeId'>,
    storeName: string,
    meta: ClientInfo,
    familyId: string,
    deviceName?: string,
  ): Promise<AuthResult> {
    const refreshToken = TokenService.newRefreshToken();

    await executor.insert(sessions).values({
      userId: user.id,
      familyId,
      tokenHash: TokenService.hashRefreshToken(refreshToken), // yang disimpan hanya hash-nya
      deviceName: deviceName ?? null,
      ip: meta.ip,
      userAgent: meta.userAgent,
      expiresAt: this.tokens.refreshExpiry(),
    });

    return {
      tokenType: 'Bearer',
      accessToken: await this.tokens.signAccess(user),
      expiresIn: this.tokens.accessTtlSeconds,
      refreshToken,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        storeId: user.storeId,
        storeName,
      },
    };
  }

  async register(dto: RegisterDto, meta: ClientInfo): Promise<AuthResult> {
    const problem = this.passwords.validate(dto.password, { email: dto.email });
    if (problem) throw new BadRequestException(problem);

    // Di-hash SEBELUM transaksi: 250 ms CPU tidak boleh menahan koneksi database
    const passwordHash = await this.passwords.hash(dto.password);

    try {
      const result = await this.db.transaction(async (tx) => {
        const [store] = await tx
          .insert(stores)
          .values({ name: dto.storeName })
          .returning();

        const [user] = await tx
          .insert(users)
          .values({
            storeId: store.id,
            name: dto.name,
            email: dto.email,
            passwordHash,
            role: 'owner', // tidak pernah dari input pengguna
          })
          .returning();

        const auth = await this.issue(
          tx,
          user,
          store.name,
          meta,
          randomUUID(),
          dto.deviceName,
        );
        return { auth, userId: user.id };
      });

      await this.record('register', meta, {
        userId: result.userId,
        emailHash: this.emailHash(dto.email),
      });
      return result.auth;
    } catch (e) {
      // Kalau transaksi gagal, toko yang baru dibuat ikut dibatalkan
      if (isUniqueViolation(e))
        throw new ConflictException('Email sudah terdaftar');
      throw e;
    }
  }

  async login(dto: LoginDto, meta: ClientInfo): Promise<AuthResult> {
    const eh = this.emailHash(dto.email);

    // 1. Terkunci? Berlaku sama untuk email terdaftar maupun tidak
    const waitMs = await this.lockRemainingMs(eh);
    if (waitMs > 0) {
      await this.record('login_blocked', meta, { emailHash: eh });
      throw new HttpException(
        {
          statusCode: HttpStatus.TOO_MANY_REQUESTS,
          message: 'Terlalu banyak percobaan masuk. Coba lagi nanti.',
          retryAfterSeconds: Math.ceil(waitMs / 1000),
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    // 2. Cari pengguna
    const [found] = await this.db
      .select({ user: users, storeName: stores.name })
      .from(users)
      .innerJoin(stores, eq(stores.id, users.storeId))
      .where(eq(users.email, dto.email))
      .limit(1);

    // 3. Selalu ada satu perbandingan bcrypt penuh, walau penggunanya tidak ada
    const passwordOk = await this.passwords.verify(
      dto.password,
      found?.user.passwordHash ?? null,
    );

    // 4. Gagal karena apa pun: pesan dan kode yang sama
    if (!found || !passwordOk || !found.user.isActive) {
      await this.record('login_failed', meta, {
        emailHash: eh,
        userId: found?.user.id,
      });
      throw new UnauthorizedException(LOGIN_FAILED);
    }

    const { user, storeName } = found;

    // 5. Hash lama (cost lebih rendah) diganti saat login berhasil
    const upgrade = this.passwords.needsRehash(user.passwordHash)
      ? { passwordHash: await this.passwords.hash(dto.password) }
      : {};

    await this.db
      .update(users)
      .set({ lastLoginAt: new Date(), ...upgrade })
      .where(eq(users.id, user.id));

    await this.record('login_success', meta, {
      emailHash: eh,
      userId: user.id,
    });

    return this.issue(
      this.db,
      user,
      storeName,
      meta,
      randomUUID(),
      dto.deviceName,
    );
  }

  private async revokeFamily(familyId: string): Promise<void> {
    await this.db
      .update(sessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(sessions.familyId, familyId), isNull(sessions.revokedAt)));
  }

  async refresh(rawToken: string, meta: ClientInfo): Promise<AuthResult> {
    const hash = TokenService.hashRefreshToken(rawToken);

    const [row] = await this.db
      .select({ session: sessions, user: users, storeName: stores.name })
      .from(sessions)
      .innerJoin(users, eq(users.id, sessions.userId))
      .innerJoin(stores, eq(stores.id, users.storeId))
      .where(eq(sessions.tokenHash, hash))
      .limit(1);

    if (!row) throw new UnauthorizedException(INVALID_REFRESH);
    const { session, user, storeName } = row;

    // Token yang sudah ditukar atau dicabut muncul lagi: kemungkinan dicuri
    if (session.usedAt || session.revokedAt) {
      await this.revokeFamily(session.familyId);
      if (session.usedAt) {
        await this.record('refresh_reuse', meta, { userId: user.id });
      }
      throw new UnauthorizedException(INVALID_REFRESH);
    }

    // Kedaluwarsa, akun dinonaktifkan, atau sesi sudah lebih tua dari batas mutlak
    const [family] = await this.db
      .select({ start: min(sessions.createdAt) })
      .from(sessions)
      .where(eq(sessions.familyId, session.familyId));

    const tooOld =
      !!family?.start && Date.now() - family.start.getTime() > MAX_SESSION_MS;

    if (session.expiresAt <= new Date() || !user.isActive || tooOld) {
      await this.revokeFamily(session.familyId);
      throw new UnauthorizedException(INVALID_REFRESH);
    }

    const result = await this.db.transaction(async (tx) => {
      // "Klaim" atomik: dari semua permintaan yang datang bersamaan dengan
      // token yang sama, hanya SATU yang berhasil mengubah usedAt dari kosong
      const claimed = await tx
        .update(sessions)
        .set({ usedAt: new Date() })
        .where(
          and(
            eq(sessions.id, session.id),
            isNull(sessions.usedAt),
            isNull(sessions.revokedAt),
          ),
        )
        .returning({ id: sessions.id });

      if (claimed.length === 0) return null;

      return this.issue(
        tx,
        user,
        storeName,
        meta,
        session.familyId,
        session.deviceName ?? undefined,
      );
    });

    if (!result) {
      // Kalah balapan: token yang sama dipakai dua kali hampir bersamaan
      await this.revokeFamily(session.familyId);
      await this.record('refresh_reuse', meta, { userId: user.id });
      throw new UnauthorizedException(INVALID_REFRESH);
    }
    return result;
  }

  /** Keluar dari satu perangkat. Idempoten: token tak dikenal pun dianggap berhasil */
  async logout(rawToken: string, meta: ClientInfo): Promise<void> {
    const [s] = await this.db
      .select({ familyId: sessions.familyId, userId: sessions.userId })
      .from(sessions)
      .where(eq(sessions.tokenHash, TokenService.hashRefreshToken(rawToken)))
      .limit(1);

    if (!s) return;

    await this.revokeFamily(s.familyId);
    await this.record('logout', meta, { userId: s.userId });
  }

  /** Keluar dari semua perangkat */
  async logoutAll(userId: string, meta: ClientInfo): Promise<void> {
    await this.db
      .update(sessions)
      .set({ revokedAt: new Date() })
      .where(and(eq(sessions.userId, userId), isNull(sessions.revokedAt)));

    await this.record('logout_all', meta, { userId });
  }

  async me(userId: string): Promise<PublicUser> {
    const [row] = await this.db
      .select({ user: users, storeName: stores.name })
      .from(users)
      .innerJoin(stores, eq(stores.id, users.storeId))
      .where(eq(users.id, userId))
      .limit(1);

    // Token masih sah tetapi akunnya sudah dinonaktifkan atau dihapus
    if (!row || !row.user.isActive) throw new UnauthorizedException();

    const { user, storeName } = row;
    return {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      storeId: user.storeId,
      storeName,
    };
  }

  /** Selalu hasilnya sama, email terdaftar atau tidak */
  async requestOtp(email: string, purpose: OtpPurpose): Promise<void> {
    const [u] = await this.db
      .select({ id: users.id })
      .from(users)
      .where(and(eq(users.email, email), eq(users.isActive, true)))
      .limit(1);

    await this.otp.request(email, purpose, !!u);
  }

  async loginWithOtp(dto: OtpLoginDto, meta: ClientInfo): Promise<AuthResult> {
    const ok = await this.otp.verify(dto.email, 'login', dto.code);

    const rows = ok
      ? await this.db
          .select({ user: users, storeName: stores.name })
          .from(users)
          .innerJoin(stores, eq(stores.id, users.storeId))
          .where(eq(users.email, dto.email))
          .limit(1)
      : [];
    const found = rows[0];

    // Kode salah, kedaluwarsa, habis percobaan, atau akun nonaktif: satu pesan
    if (!found || !found.user.isActive) {
      throw new UnauthorizedException('Kode salah atau kedaluwarsa');
    }

    // Kode dari email = bukti pemilik email. Sekalian menandai email terverifikasi
    const now = new Date();
    await this.db
      .update(users)
      .set({
        lastLoginAt: now,
        emailVerifiedAt: found.user.emailVerifiedAt ?? now,
      })
      .where(eq(users.id, found.user.id));

    await this.record('login_success', meta, {
      emailHash: this.emailHash(dto.email),
      userId: found.user.id,
    });

    return this.issue(
      this.db,
      found.user,
      found.storeName,
      meta,
      randomUUID(),
      dto.deviceName,
    );
  }
}
