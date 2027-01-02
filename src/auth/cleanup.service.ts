import {
  Inject,
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
} from '@nestjs/common';
import { and, eq, isNull, lt, notExists, or, sql } from 'drizzle-orm';
import { authEvents, otps, sessions, stores, users } from '../db/schema.js';
import { DB, type Database } from '../db/db.module.js';

const DAY = 86_400_000;

@Injectable()
export class CleanupService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger(CleanupService.name);
  private timer?: NodeJS.Timeout;

  constructor(@Inject(DB) private readonly db: Database) {}

  onModuleInit() {
    void this.run();
    this.timer = setInterval(() => void this.run(), 6 * 3_600_000);
    this.timer.unref(); // tidak menahan proses saat dimatikan
  }

  onModuleDestroy() {
    clearInterval(this.timer);
  }

  async run() {
    const ago = (days: number) => new Date(Date.now() - days * DAY);

    try {
      await this.db.delete(otps).where(lt(otps.expiresAt, new Date()));

      // Akun yang tidak diverifikasi dalam 7 hari: pendaftar iseng atau email orang lain
      await this.db
        .delete(users)
        .where(and(isNull(users.emailVerifiedAt), lt(users.createdAt, ago(7))));

      // Toko yang tidak punya pengguna lagi ikut dihapus
      await this.db.delete(stores).where(
        notExists(
          this.db
            .select({ one: sql`1` })
            .from(users)
            .where(eq(users.storeId, stores.id)),
        ),
      );

      // Sesi kedaluwarsa atau dicabut lebih dari 7 hari lalu
      await this.db
        .delete(sessions)
        .where(
          or(lt(sessions.expiresAt, ago(7)), lt(sessions.revokedAt, ago(7))),
        );

      // Alamat IP termasuk data pribadi: jangan disimpan selamanya
      await this.db.delete(authEvents).where(lt(authEvents.createdAt, ago(90)));
    } catch (e) {
      this.log.warn(`Pembersihan gagal: ${(e as Error).message}`);
    }
  }
}
