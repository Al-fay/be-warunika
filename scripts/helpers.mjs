import pg from 'pg';

// HANYA untuk pengujian lokal: menandai email terverifikasi tanpa lewat kode
export async function verifyInDb(email) {
  const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  try {
    await c.query(
      'UPDATE users SET email_verified_at = now() WHERE email = $1',
      [email],
    );
  } finally {
    await c.end();
  }
}
