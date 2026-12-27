const BASE = process.env.BASE_URL ?? 'http://localhost:3000';
const email = `uji.${Date.now()}@mail.com`;
const password = 'Kopi-Senja-2026!';
let gagal = 0;

async function call(method, path, { body, token } = {}) {
  const res = await fetch(BASE + path, {
    method,
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: res.status, json };
}

function cek(nama, ok, info = '') {
  console.log(`${ok ? 'LULUS' : 'GAGAL'}  ${nama}${ok ? '' : `  (${info})`}`);
  if (!ok) gagal++;
}

const login = () => call('POST', '/auth/login', { body: { email, password } });
const refresh = (refreshToken) =>
  call('POST', '/auth/refresh', { body: { refreshToken } });

// --- Daftar dan masuk ---
const reg = await call('POST', '/auth/register', {
  body: { storeName: 'Toko Uji', name: 'Penguji', email, password },
});
cek('register', reg.status === 201 && !!reg.json?.refreshToken, reg.status);

const l1 = await login();
cek('login', l1.status === 200, l1.status);
const { accessToken } = l1.json;

// --- Endpoint yang dijaga ---
const me = await call('GET', '/auth/me', { token: accessToken });
cek(
  'me dengan token sah',
  me.status === 200 && me.json?.email === email && !('passwordHash' in me.json),
  me.status,
);
cek('me tanpa token ditolak', (await call('GET', '/auth/me')).status === 401);
cek(
  'me dengan token dirusak ditolak',
  (await call('GET', '/auth/me', { token: accessToken.slice(0, -3) + 'abc' }))
    .status === 401,
);

// --- Rotasi dan deteksi pencurian ---
const lama = l1.json.refreshToken;
const r1 = await refresh(lama);
cek(
  'refresh menerbitkan token baru',
  r1.status === 200 && r1.json?.refreshToken !== lama,
  r1.status,
);
const baru = r1.json?.refreshToken;

cek('token lama dipakai ulang ditolak', (await refresh(lama)).status === 401);
cek(
  'token baru IKUT dicabut (keluarga dicabut)',
  (await refresh(baru)).status === 401,
);

// --- Logout satu perangkat ---
const l2 = await login();
const out = await call('POST', '/auth/logout', {
  body: { refreshToken: l2.json.refreshToken },
});
cek('logout 204', out.status === 204, out.status);
cek(
  'token setelah logout ditolak',
  (await refresh(l2.json.refreshToken)).status === 401,
);
cek(
  'logout ulang tetap 204 (idempoten)',
  (
    await call('POST', '/auth/logout', {
      body: { refreshToken: l2.json.refreshToken },
    })
  ).status === 204,
);

// --- Logout semua perangkat ---
const a = (await login()).json;
const b = (await login()).json;
cek(
  'logout-all 204',
  (await call('POST', '/auth/logout-all', { token: a.accessToken })).status ===
    204,
);
cek(
  'semua sesi mati',
  (await refresh(a.refreshToken)).status === 401 &&
    (await refresh(b.refreshToken)).status === 401,
);

// --- Dua refresh bersamaan dengan token yang sama ---
const c = (await login()).json;
const [x, y] = await Promise.all([
  refresh(c.refreshToken),
  refresh(c.refreshToken),
]);
cek(
  'dua refresh bersamaan: hanya satu berhasil',
  [x.status, y.status].sort().join() === '200,401',
  `${x.status},${y.status}`,
);

// --- Masukan buruk ---
cek('format refresh token salah -> 400', (await refresh('abc')).status === 400);
cek(
  'refresh token acak tak dikenal -> 401',
  (await refresh('A'.repeat(64))).status === 401,
);

console.log(
  gagal === 0 ? '\nSemua skenario lulus' : `\n${gagal} skenario gagal`,
);
process.exit(gagal === 0 ? 0 : 1);
