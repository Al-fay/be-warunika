import { z } from 'zod';

const secret = z
  .string()
  .min(32, 'minimal 32 karakter')
  .refine((v) => !/ganti|change|example/i.test(v), {
    message: 'masih berupa contoh, buat nilai acak',
  });

export const envSchema = z
  .object({
    NODE_ENV: z
      .enum(['development', 'test', 'production'])
      .default('development'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),

    // Jumlah lapis reverse proxy (Nginx/Caddy) di depan aplikasi. 0 = tidak ada
    TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),

    // Asal web yang boleh memanggil API dari browser, dipisah koma. Kosong = tidak ada
    CORS_ORIGINS: z
      .string()
      .default('')
      .transform((s) =>
        s
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean),
      ),

    DATABASE_URL: z
      .string()
      .min(1)
      .refine((v) => /^postgres(ql)?:\/\//.test(v), {
        message: 'harus berupa URL postgresql://...',
      }),

    GOOGLE_CLIENT_IDS: z
      .string()
      .default('')
      .transform((s) =>
        s
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean),
      )
      .refine(
        (ids) => ids.every((id) => id.endsWith('.apps.googleusercontent.com')),
        {
          message: 'tiap ID harus berakhiran .apps.googleusercontent.com',
        },
      ),

    JWT_ACCESS_SECRET: secret,
    AUDIT_HMAC_SECRET: secret,
    JWT_ISSUER: z.string().min(1).default('be-warunika'),
    JWT_AUDIENCE: z.string().min(1).default('warunika-app'),
    ACCESS_TOKEN_TTL_SECONDS: z.coerce
      .number()
      .int()
      .min(60)
      .max(3600)
      .default(900),
    REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().min(1).max(90).default(30),
    RESEND_API_KEY: z.string().startsWith('re_', 'harus diawali re_'),
    MAIL_FROM: z.string().min(3).max(200),
    OTP_HMAC_SECRET: secret,
    MAIL_DRY_RUN: z
      .enum(['true', 'false'])
      .default('false')
      .transform((v) => v === 'true'),
  })
  // Satu kunci untuk dua keperluan melemahkan keduanya
  .refine(
    (e) =>
      new Set([e.JWT_ACCESS_SECRET, e.AUDIT_HMAC_SECRET, e.OTP_HMAC_SECRET])
        .size === 3,
    {
      message:
        'JWT_ACCESS_SECRET, AUDIT_HMAC_SECRET, dan OTP_HMAC_SECRET harus berbeda',
      path: ['OTP_HMAC_SECRET'],
    },
  )
  // Mode uji mencetak kode OTP ke log. Tidak boleh sampai ke produksi
  .refine((e) => !(e.NODE_ENV === 'production' && e.MAIL_DRY_RUN), {
    message: 'tidak boleh aktif di production',
    path: ['MAIL_DRY_RUN'],
  });

export type Env = z.infer<typeof envSchema>;

export function validateEnv(raw: Record<string, unknown>): Env {
  const result = envSchema.safeParse(raw);

  if (!result.success) {
    // Hanya nama variabel dan alasannya yang ditulis, nilainya tidak,
    // karena nilai bisa berupa rahasia
    const lines = result.error.issues.map(
      (i) => `- ${i.path.join('.')}: ${i.message}`,
    );
    throw new Error(`Konfigurasi .env tidak valid:\n${lines.join('\n')}`);
  }
  return result.data;
}
