const BASE = process.env.BASE_URL ?? 'http://localhost:3000';
let gagal = 0;

const send = async (method, path, { body, raw, headers = {} } = {}) => {
  const res = await fetch(BASE + path, {
    method,
    headers: { 'content-type': 'application/json', ...headers },
    body: raw ?? (body ? JSON.stringify(body) : undefined),
  });
  return { status: res.status, headers: res.headers, text: await res.text() };
};
const cek = (nama, ok, info = '') => {
  console.log(`${ok ? 'LULUS' : 'GAGAL'}  ${nama}${ok ? '' : `  (${info})`}`);
  if (!ok) gagal++;
};
const login = (email, extra) =>
  send('POST', '/auth/login', {
    body: { email, password: 'salah-salah-123' },
    headers: extra,
  });

// --- Header ---
const h = await send('GET', '/health');
cek(
  'CSP ketat',
  (h.headers.get('content-security-policy') ?? '').includes(
    "default-src 'none'",
  ),
);
cek('nosniff', h.headers.get('x-content-type-options') === 'nosniff');
cek('tanpa cache', h.headers.get('cache-control') === 'no-store');
cek('tanpa X-Powered-By', !h.headers.has('x-powered-by'));

// --- Kebocoran informasi ---
const nf = await send('GET', '/tidak-ada');
cek(
  '404 tanpa jejak tumpukan',
  nf.status === 404 && !nf.text.includes('node_modules'),
);
const bad = await send('POST', '/auth/login', { raw: '{bukan json' });
cek(
  'JSON rusak -> 400 tanpa jejak tumpukan',
  bad.status === 400 && !bad.text.includes('node_modules'),
  bad.status,
);
cek(
  'metode salah tidak membuka endpoint',
  (await send('GET', '/auth/login')).status === 404,
);

// --- Injeksi ---
cek('SQLi di email -> 400', (await login("' OR '1'='1")).status === 400);
const inj = await login("a'or'1'='1@mail.com");
cek(
  'SQLi lolos validasi tetap diperlakukan sebagai data (401, bukan 200/500)',
  inj.status === 401,
  inj.status,
);
cek(
  'objek di email -> 400',
  (
    await send('POST', '/auth/login', {
      body: { email: { $ne: '' }, password: 'x' },
    })
  ).status === 400,
);
cek(
  'XSS di nama toko -> 400',
  (
    await send('POST', '/auth/register', {
      body: {
        storeName: '<script>alert(1)</script>',
        name: 'Tes',
        email: 'xss@mail.com',
        password: 'Kopi-Senja-2026!',
      },
    })
  ).status === 400,
);

// --- Ukuran dan CORS ---
cek(
  'body 60 KB ditolak (413)',
  (await send('POST', '/auth/login', { raw: 'a'.repeat(60_000) })).status ===
    413,
);
const cors = await send('GET', '/health', {
  headers: { origin: 'https://situs-jahat.example' },
});
cek(
  'CORS tertutup untuk situs asing',
  !cors.headers.has('access-control-allow-origin'),
);

// --- IP palsu tidak boleh melewati pembatas ---
// (hanya bermakna kalau TRUST_PROXY_HOPS=0, dan dijalankan terakhir karena memicu blokir)
const codes = [];
let retryAfter = null;
for (let i = 0; i < 24; i++) {
  const r = await login(`orang.${Date.now()}.${i}@mail.com`, {
    'x-forwarded-for': `203.0.113.${i + 1}`,
  });
  codes.push(r.status);
  if (r.status === 429) retryAfter ??= r.headers.get('retry-after');
}
cek(
  'header X-Forwarded-For palsu diabaikan: tetap kena 429',
  codes.includes(429),
  codes.join(),
);
cek('respons 429 memuat Retry-After', !!retryAfter);

console.log(
  gagal === 0 ? '\nSemua pemeriksaan lulus' : `\n${gagal} pemeriksaan gagal`,
);
console.log(
  'Restart server sebelum menjalankan skrip lain: pembatas IP baru terpakai.',
);
process.exit(gagal === 0 ? 0 : 1);
