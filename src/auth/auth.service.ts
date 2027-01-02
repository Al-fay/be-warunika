import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  Logger,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { and, count, eq, gt, inArray, isNull, max } from 'drizzle-orm';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import type { ClientInfo } from '../common/client.decorator.js';
import { isUniqueViolation } from '../common/db-errors.js';
import type { Env } from '../config/env.js';
import { DB, type Database } from '../db/db.module.js';
import { authEvents, sessions, stores, users } from '../db/schema.js';
import type { AuthEventType, User } from '../db/schema.js';
import type { GoogleLoginDto } from './dto/google-login.dto.js';
import type { LoginDto } from './dto/login.dto.js';
import type { RegisterDto } from './dto/register.dto.js';
import { PasswordService } from './password.service.js';
import { TokenService } from './token.service.js';
import type { OtpPurpose } from '../db/schema.js';
import type { OtpLoginDto } from './dto/otp-login.dto.js';
import { OtpService } from './otp.service.js';
import { MailService } from './mail.service.js';
import { ResetPasswordDto } from './dto/reset-password.dto.js';
import { GoogleService } from './google.service.js';
import { VerifyRegistrationDto } from './dto/verify-registration.dto.js';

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
    private readonly mail: MailService,
    private readonly google: GoogleService,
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
          inArray(authEvents.type, ['login_success', 'password_reset']),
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
    startedAt?: Date,
  ): Promise<AuthResult> {
    const refreshToken = TokenService.newRefreshToken();

    await executor.insert(sessions).values({
      userId: user.id,
      familyId,
      familyStartedAt: startedAt,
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

  // Nama dari Google tidak dipercaya mentah-mentah
  private cleanName(raw: string): string {
    const clean = raw
      .normalize('NFC')
      .replace(/[\u0000-\u001F\u007F<>]/g, '')
      .trim()
      .slice(0, 100);
    return clean.length >= 2 ? clean : 'Pengguna';
  }

  async loginWithGoogle(
    dto: GoogleLoginDto,
    meta: ClientInfo,
  ): Promise<AuthResult> {
    if (!this.google.enabled) {
      throw new ServiceUnavailableException('Login Google belum diaktifkan');
    }

    let g;
    try {
      g = await this.google.verify(dto.idToken);
    } catch {
      // Sengaja seragam: kedaluwarsa, audience salah, dan palsu tidak dibedakan
      throw new UnauthorizedException('Token Google tidak valid');
    }

    const find = () =>
      this.db
        .select({ user: users, storeName: stores.name })
        .from(users)
        .innerJoin(stores, eq(stores.id, users.storeId));

    // 1. Sudah pernah tertaut ke akun Google ini
    let [found] = await find().where(eq(users.googleSub, g.sub)).limit(1);

    // 2. Belum tertaut: cocokkan lewat email
    if (!found) {
      [found] = await find().where(eq(users.email, g.email)).limit(1);

      if (found) {
        if (found.user.googleSub) {
          throw new ConflictException(
            'Email ini sudah tertaut ke akun Google lain',
          );
        }
        // Google sudah membuktikan pemilik email. Password yang dibuat sebelum bukti
        // ini (mungkin oleh penyerang) dibuang, jadi tidak ada lagi syarat "OTP dulu"
        if (!found.user.emailVerifiedAt) {
          await this.discardUnprovenCredentials(found.user.id);
        }
        await this.db
          .update(users)
          .set({ googleSub: g.sub })
          .where(and(eq(users.id, found.user.id), isNull(users.googleSub)));
      }
    }

    // 3. Pengguna baru: buat toko dan akun
    if (!found) {
      const name = this.cleanName(g.name);
      // Password acak yang tidak pernah diketahui siapa pun. Pengguna bisa membuat
      // password sungguhan nanti lewat "lupa password"
      const passwordHash = await this.passwords.hash(
        randomBytes(32).toString('hex'),
      );

      try {
        found = await this.db.transaction(async (tx) => {
          const [store] = await tx
            .insert(stores)
            .values({ name: dto.storeName ?? `Toko ${name}`.slice(0, 100) })
            .returning();

          const [user] = await tx
            .insert(users)
            .values({
              storeId: store.id,
              name,
              email: g.email,
              passwordHash,
              role: 'owner',
              googleSub: g.sub,
              emailVerifiedAt: new Date(), // Google sudah memverifikasi email ini
            })
            .returning();

          return { user, storeName: store.name };
        });
      } catch (e) {
        // Dua permintaan pertama bersamaan: yang kedua kalah
        if (isUniqueViolation(e)) {
          throw new ConflictException(
            'Akun sedang dibuat. Coba lagi sebentar.',
          );
        }
        throw e;
      }
    }

    if (!found.user.isActive) {
      throw new UnauthorizedException('Akun tidak dapat digunakan');
    }

    const now = new Date();
    await this.db
      .update(users)
      .set({
        lastLoginAt: now,
        emailVerifiedAt: found.user.emailVerifiedAt ?? now,
      })
      .where(eq(users.id, found.user.id));

    await this.record('login_success', meta, {
      emailHash: this.emailHash(g.email),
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

  async register(
    dto: RegisterDto,
    meta: ClientInfo,
  ): Promise<{ message: string; email: string }> {
    const problem = this.passwords.validate(dto.password, { email: dto.email });
    if (problem) throw new BadRequestException(problem);

    // Di-hash SEBELUM transaksi: 250 ms CPU tidak boleh menahan koneksi database
    const passwordHash = await this.passwords.hash(dto.password);

    try {
      const userId = await this.db.transaction(async (tx) => {
        const [existing] = await tx
          .select({
            id: users.id,
            storeId: users.storeId,
            verifiedAt: users.emailVerifiedAt,
          })
          .from(users)
          .where(eq(users.email, dto.email))
          .limit(1);

        if (existing?.verifiedAt)
          throw new ConflictException('Email sudah terdaftar');

        if (existing) {
          // Email ini belum terbukti milik siapa pun, jadi pendaftar terbaru
          // yang boleh memakainya. Aman karena verifikasi menuntut password-nya juga
          const now = new Date();
          await tx
            .update(users)
            .set({ name: dto.name, passwordHash, passwordChangedAt: now })
            .where(eq(users.id, existing.id));
          await tx
            .update(stores)
            .set({ name: dto.storeName })
            .where(eq(stores.id, existing.storeId));
          await tx
            .update(sessions)
            .set({ revokedAt: now })
            .where(
              and(eq(sessions.userId, existing.id), isNull(sessions.revokedAt)),
            );
          return existing.id;
        }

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
          .returning({ id: users.id });
        return user.id;
      });

      await this.record('register', meta, {
        userId,
        emailHash: this.emailHash(dto.email),
      });
      await this.otp.request(dto.email, 'verify_email', true);
    } catch (e) {
      if (isUniqueViolation(e))
        throw new ConflictException('Email sudah terdaftar');
      throw e;
    }

    return {
      message: 'Kode verifikasi dikirim ke email. Berlaku 10 menit.',
      email: dto.email,
    };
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

    if (!user.emailVerifiedAt) {
      throw new ForbiddenException({
        statusCode: 403,
        code: 'email_not_verified',
        message:
          'Email belum diverifikasi. Minta kode verifikasi baru, lalu masukkan kodenya.',
      });
    }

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
    const tooOld =
      Date.now() - session.familyStartedAt.getTime() > MAX_SESSION_MS;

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
        session.familyStartedAt,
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
      .select({ verifiedAt: users.emailVerifiedAt })
      .from(users)
      .where(and(eq(users.email, email), eq(users.isActive, true)))
      .limit(1);

    // Kode verifikasi hanya berarti untuk akun yang belum terverifikasi
    const eligible = !!u && (purpose !== 'verify_email' || !u.verifiedAt);
    await this.otp.request(email, purpose, eligible);
  }

  private findByEmail(email: string) {
    return this.db
      .select({ user: users, storeName: stores.name })
      .from(users)
      .innerJoin(stores, eq(stores.id, users.storeId))
      .where(eq(users.email, email))
      .limit(1);
  }

  /** Password yang dibuat sebelum ada bukti pemilik email dibuang, begitu juga sesinya */
  private async discardUnprovenCredentials(userId: string): Promise<void> {
    const passwordHash = await this.passwords.hash(
      randomBytes(32).toString('hex'),
    );
    const now = new Date();

    await this.db.transaction(async (tx) => {
      await tx
        .update(users)
        .set({ passwordHash, passwordChangedAt: now })
        .where(eq(users.id, userId));
      await tx
        .update(sessions)
        .set({ revokedAt: now })
        .where(and(eq(sessions.userId, userId), isNull(sessions.revokedAt)));
    });
  }

  private async completeLogin(
    found: { user: User; storeName: string },
    dto: { email: string; deviceName?: string },
    meta: ClientInfo,
  ): Promise<AuthResult> {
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

  async loginWithOtp(dto: OtpLoginDto, meta: ClientInfo): Promise<AuthResult> {
    const ok = await this.otp.verify(dto.email, 'login', dto.code);
    const [found] = ok ? await this.findByEmail(dto.email) : [];

    // Kode salah, kedaluwarsa, habis percobaan, atau akun nonaktif: satu pesan
    if (!found || !found.user.isActive) {
      throw new UnauthorizedException('Kode salah atau kedaluwarsa');
    }

    // Pemilik email baru saja terbukti. Password lama (mungkin buatan penyerang) dibuang
    if (!found.user.emailVerifiedAt) {
      await this.discardUnprovenCredentials(found.user.id);
    }
    return this.completeLogin(found, dto, meta);
  }

  async verifyRegistration(
    dto: VerifyRegistrationDto,
    meta: ClientInfo,
  ): Promise<AuthResult> {
    const ok = await this.otp.verify(dto.email, 'verify_email', dto.code);
    const [found] = ok ? await this.findByEmail(dto.email) : [];

    // Selalu satu perbandingan bcrypt penuh, betul atau salah kodenya, supaya
    // waktu respons tidak membocorkan apakah kodenya benar
    const passwordOk = await this.passwords.verify(
      dto.password,
      found?.user.passwordHash ?? null,
    );

    if (!found || !found.user.isActive || !passwordOk) {
      throw new UnauthorizedException('Kode salah atau kedaluwarsa');
    }
    return this.completeLogin(found, dto, meta);
  }

  async resetPassword(dto: ResetPasswordDto, meta: ClientInfo): Promise<void> {
    // 1. Password lemah ditolak SEBELUM kode diperiksa, supaya salah ketik password
    //    tidak menghabiskan 5 percobaan kode
    const problem = this.passwords.validate(dto.newPassword, {
      email: dto.email,
    });
    if (problem) throw new BadRequestException(problem);

    // 2. Kode sekali pakai, maksimal 5 percobaan
    const ok = await this.otp.verify(dto.email, 'reset_password', dto.code);

    const [user] = ok
      ? await this.db
          .select({
            id: users.id,
            isActive: users.isActive,
            verifiedAt: users.emailVerifiedAt,
          })
          .from(users)
          .where(eq(users.email, dto.email))
          .limit(1)
      : [];

    // Kode salah, kedaluwarsa, habis percobaan, atau akun nonaktif: satu pesan
    if (!user || !user.isActive) {
      throw new UnauthorizedException('Kode salah atau kedaluwarsa');
    }

    // 3. bcrypt baru dijalankan setelah kode terbukti benar. Tebakan kode
    //    yang salah tidak memakan 250 ms CPU
    const passwordHash = await this.passwords.hash(dto.newPassword);
    const now = new Date();

    // 4. Ganti password dan keluarkan semua perangkat dalam satu transaksi
    await this.db.transaction(async (tx) => {
      await tx
        .update(users)
        .set({
          passwordHash,
          passwordChangedAt: now,
          emailVerifiedAt: user.verifiedAt ?? now, // kode dari email = bukti pemilik
        })
        .where(eq(users.id, user.id));

      await tx
        .update(sessions)
        .set({ revokedAt: now })
        .where(and(eq(sessions.userId, user.id), isNull(sessions.revokedAt)));
    });

    await this.record('password_reset', meta, {
      userId: user.id,
      emailHash: this.emailHash(dto.email),
    });

    // Pemberitahuan ke pemilik. Tidak ditunggu, dan gagal kirim tidak menggagalkan reset
    void this.mail
      .send(
        dto.email,
        'Password Warunika diubah',
        'Password akun Warunika kamu baru saja diubah lewat fitur lupa password, ' +
          'dan semua perangkat dikeluarkan dari akun.\n\n' +
          'Kalau ini bukan kamu, segera atur ulang password lagi dan amankan akun emailmu.',
      )
      .catch((e: Error) =>
        this.logger.error(`Gagal mengirim pemberitahuan reset: ${e.message}`),
      );
  }
}
