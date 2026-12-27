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
  })
  // Satu kunci untuk dua keperluan melemahkan keduanya
  .refine((e) => e.JWT_ACCESS_SECRET !== e.AUDIT_HMAC_SECRET, {
    message: 'JWT_ACCESS_SECRET dan AUDIT_HMAC_SECRET tidak boleh sama',
    path: ['AUDIT_HMAC_SECRET'],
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
