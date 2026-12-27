const BASE = process.env.BASE_URL ?? 'http://localhost:3000';
const email = `otp.${Date.now()}@mail.com`;
let gagal = 0;

const call = async (path, body) => {
  const r = await fetch(BASE + path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: r.status, text: await r.text() };
};
const cek = (nama, ok, info = '') => {
  console.log(`${ok ? 'LULUS' : 'GAGAL'}  ${nama}${ok ? '' : `  (${info})`}`);
  if (!ok) gagal++;
};

await call('/auth/register', {
  storeName: 'Toko OTP',
  name: 'Penguji',
  email,
  password: 'Kopi-Senja-2026!',
});

const ada = await call('/auth/otp/request', { email, purpose: 'login' });
const tidakAda = await call('/auth/otp/request', {
  email: `tidak.ada.${Date.now()}@mail.com`,
  purpose: 'login',
});
cek('request email terdaftar -> 202', ada.status === 202, ada.status);
cek(
  'respons identik untuk email tak terdaftar',
  ada.status === tidakAda.status && ada.text === tidakAda.text,
);
cek(
  'request ulang dalam jeda tetap 202',
  (await call('/auth/otp/request', { email, purpose: 'login' })).status === 202,
);

const salah = (e) => call('/auth/otp/login', { email: e, code: '000000' });
const hasil = [];
for (let i = 0; i < 6; i++) hasil.push((await salah(email)).status);
cek(
  'kode salah selalu 401, juga setelah 5 percobaan',
  hasil.every((s) => s === 401),
  hasil.join(),
);
cek(
  'pesan identik untuk email ada dan tidak ada',
  (await salah(email)).text === (await salah('tidak.ada.lain@mail.com')).text,
);

cek(
  'kode bukan 6 angka -> 400',
  (await call('/auth/otp/login', { email, code: '12ab56' })).status === 400,
);
cek(
  'field tambahan -> 400',
  (await call('/auth/otp/login', { email, code: '123456', role: 'owner' }))
    .status === 400,
);
cek(
  'purpose asing -> 400',
  (await call('/auth/otp/request', { email, purpose: 'admin' })).status === 400,
);

console.log(
  gagal === 0 ? '\nSemua skenario lulus' : `\n${gagal} skenario gagal`,
);
process.exit(gagal === 0 ? 0 : 1);
