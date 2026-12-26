import { z } from 'zod';

export const envSchema = z.object({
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
});

export type Env = z.infer<typeof envSchema>;

export function validateEnv(raw: Record<string, unknown>): Env {
  const result = envSchema.safeParse(raw);

  if (!result.success) {
    const lines = result.error.issues.map(
      (i) => `- ${i.path.join('.')}: ${i.message}`,
    );
    throw new Error(`Konfigurasi .env tidak valid:\n${lines.join('\n')}`);
  }
  return result.data;
}
