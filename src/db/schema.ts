import { sql } from 'drizzle-orm';
import {
  boolean,
  char,
  check,
  index,
  pgEnum,
  pgTable,
  smallint,
  text,
  timestamp,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

export const userRole = pgEnum('user_role', ['owner', 'cashier']);

export const authEventType = pgEnum('auth_event_type', [
  'register',
  'login_success',
  'login_failed',
  'login_blocked',
  'refresh_reuse',
  'logout',
  'logout_all',
  'password_reset',
]);

const timestamptz = (name: string) => timestamp(name, { withTimezone: true });

export const stores = pgTable('stores', {
  id: uuid('id').primaryKey().defaultRandom(),
  name: varchar('name', { length: 100 }).notNull(),
  createdAt: timestamptz('created_at').notNull().defaultNow(),
});

export const users = pgTable(
  'users',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    storeId: uuid('store_id')
      .notNull()
      .references(() => stores.id, { onDelete: 'cascade' }),
    name: varchar('name', { length: 100 }).notNull(),
    email: varchar('email', { length: 254 }).notNull(),
    passwordHash: text('password_hash').notNull(),
    role: userRole('role').notNull().default('owner'),
    isActive: boolean('is_active').notNull().default(true),
    lastLoginAt: timestamptz('last_login_at'),
    emailVerifiedAt: timestamptz('email_verified_at'),
    googleSub: varchar('google_sub', { length: 255 }),
    passwordChangedAt: timestamptz('password_changed_at')
      .notNull()
      .defaultNow(),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
    updatedAt: timestamptz('updated_at')
      .notNull()
      .defaultNow()
      .$onUpdate(() => new Date()),
  },
  (t) => [
    uniqueIndex('users_email_uq').on(t.email),
    index('users_store_idx').on(t.storeId),
    check('users_email_lowercase', sql`${t.email} = lower(${t.email})`),
    uniqueIndex('users_google_sub_uq').on(t.googleSub),
  ],
);

export const sessions = pgTable(
  'sessions',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    // Semua token turunan dari satu login punya familyId yang sama
    familyId: uuid('family_id').notNull(),
    familyStartedAt: timestamptz('family_started_at').notNull().defaultNow(),
    // SHA-256 dari token, dalam hex. Token aslinya tidak pernah disimpan
    tokenHash: char('token_hash', { length: 64 }).notNull(),
    deviceName: varchar('device_name', { length: 100 }),
    ip: varchar('ip', { length: 45 }),
    userAgent: varchar('user_agent', { length: 255 }),
    expiresAt: timestamptz('expires_at').notNull(),
    usedAt: timestamptz('used_at'),
    revokedAt: timestamptz('revoked_at'),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex('sessions_token_hash_uq').on(t.tokenHash),
    index('sessions_user_idx').on(t.userId),
    index('sessions_family_idx').on(t.familyId),
  ],
);

export const authEvents = pgTable(
  'auth_events',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    type: authEventType('type').notNull(),
    userId: uuid('user_id').references(() => users.id, {
      onDelete: 'set null',
    }),
    emailHash: char('email_hash', { length: 64 }),
    ip: varchar('ip', { length: 45 }),
    userAgent: varchar('user_agent', { length: 255 }),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
  },
  (t) => [
    index('auth_events_email_idx').on(t.emailHash, t.createdAt),
    index('auth_events_created_idx').on(t.createdAt),
  ],
);

export const otpPurpose = pgEnum('otp_purpose', [
  'login',
  'reset_password',
  'verify_email',
]);

export const otps = pgTable(
  'otps',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    email: varchar('email', { length: 254 }).notNull(),
    purpose: otpPurpose('purpose').notNull(),
    codeHash: char('code_hash', { length: 64 }).notNull(),
    attempts: smallint('attempts').notNull().default(0),
    expiresAt: timestamptz('expires_at').notNull(),
    createdAt: timestamptz('created_at').notNull().defaultNow(),
  },
  (t) => [
    // Satu kode aktif per email dan keperluan. Tabel ini tidak bisa membengkak
    uniqueIndex('otps_email_purpose_uq').on(t.email, t.purpose),
    check('otps_email_lowercase', sql`${t.email} = lower(${t.email})`),
  ],
);

export type Store = typeof stores.$inferSelect;
export type User = typeof users.$inferSelect;
export type Session = typeof sessions.$inferSelect;
export type AuthEventType = (typeof authEventType.enumValues)[number];
export type UserRole = (typeof userRole.enumValues)[number];
export type OtpPurpose = (typeof otpPurpose.enumValues)[number];
