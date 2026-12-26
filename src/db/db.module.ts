import {
  Global,
  Inject,
  Module,
  OnApplicationShutdown,
  OnModuleInit,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import type { Env } from '../config/env.js';
import * as schema from './schema.js';

export const PG_POOL = Symbol('PG_POOL');
export const DB = Symbol('DB');

const createDb = (pool: Pool) => drizzle({ client: pool, schema });
export type Database = ReturnType<typeof createDb>;

@Global()
@Module({
  providers: [
    {
      provide: PG_POOL,
      inject: [ConfigService],
      useFactory: (config: ConfigService<Env, true>) => {
        const pool = new Pool({
          connectionString: config.get('DATABASE_URL', { infer: true }),
          max: 10,
          idleTimeoutMillis: 30_000,
          connectionTimeoutMillis: 5_000,
        });

        // Tanpa ini, satu koneksi idle yang putus bisa menjatuhkan seluruh proses
        pool.on('error', (err) =>
          console.error('Koneksi database error:', err.message),
        );
        return pool;
      },
    },
    { provide: DB, inject: [PG_POOL], useFactory: createDb },
  ],
  exports: [DB],
})
export class DbModule implements OnModuleInit, OnApplicationShutdown {
  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  async onModuleInit() {
    await this.pool.query('select 1');
  }

  async onApplicationShutdown() {
    await this.pool.end();
  }
}
