import { createInterface } from 'node:readline/promises';

const BASE = process.env.BASE_URL ?? 'http://localhost:3000';
const email = `reset.${Date.now()}@mail.com`;
const lama = 'Kopi-Senja-2026!';
const baru = 'Teh-Manis-Dingin-77!';
let gagal = 0;

const call = async (path, body) => {
  const r = await fetch(BASE + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await r.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: r.status, json, text };
};
const cek = (nama, ok, info = '') => {
  console.log(`${ok ? 'LULUS' : 'GAGAL'}  ${nama}${ok ? '' : `  (${info})`}`);
  if (!ok) gagal++;
};
const login = (password) => call('/auth/login', { email, password });

await call('/auth/register', {
  storeName: 'Toko Reset',
  name: 'Penguji',
  email,
  password: lama,
});
const sesiLama = (await login(lama)).json.refreshToken;

// Kunci akun: 5 password salah, lalu yang ke-6 diblokir
for (let i = 0; i < 5; i++) await login('salah-salah-123');
cek('akun terkunci setelah 5 kegagalan', (await login(lama)).status === 429);

cek(
  'request kode -> 202',
  (await call('/auth/otp/request', { email, purpose: 'reset_password' }))
    .status === 202,
);

const reset = (code, newPassword) =>
  call('/auth/password/reset', { email, code, newPassword });

cek(
  'password lemah ditolak (400) walau kode salah',
  (await reset('000000', 'Password123!')).status === 400,
);
cek('kode salah -> 401', (await reset('000000', baru)).status === 401);
cek(
  'email tak terdaftar -> 401 dan pesan sama',
  (
    await call('/auth/password/reset', {
      email: 'tidak.ada@mail.com',
      code: '000000',
      newPassword: baru,
    })
  ).text === (await reset('000000', baru)).text,
);
cek(
  'field tambahan -> 400',
  (
    await call('/auth/password/reset', {
      email,
      code: '123456',
      newPassword: baru,
      role: 'owner',
    })
  ).status === 400,
);

const rl = createInterface({ input: process.stdin, output: process.stdout });
const code = (await rl.question('\nMasukkan kode dari konsol server: ')).trim();
rl.close();

cek('reset dengan kode benar -> 204', (await reset(code, baru)).status === 204);
cek(
  'kode yang sama tidak bisa dipakai lagi',
  (await reset(code, baru)).status === 401,
);

cek('password lama tidak berlaku', (await login(lama)).status === 401);
cek(
  'password baru langsung bisa dipakai (kunci terbuka)',
  (await login(baru)).status === 200,
);
cek(
  'sesi lama dicabut',
  (await call('/auth/refresh', { refreshToken: sesiLama })).status === 401,
);

console.log(
  gagal === 0 ? '\nSemua skenario lulus' : `\n${gagal} skenario gagal`,
);
process.exit(gagal === 0 ? 0 : 1);
