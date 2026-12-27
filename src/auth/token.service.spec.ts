import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import type { Env } from '../config/env.js';
import { TokenService } from './token.service.js';

const SECRET = 'a'.repeat(48); // hanya untuk tes
const ISSUER = 'be-warunika';
const AUDIENCE = 'warunika-app';
const USER = {
  id: '3f2b8c1e-9d4a-4b6e-8a1f-2c7d5e9b0a13',
  role: 'owner' as const,
  storeId: '7a1c2e90-1b3d-4f5a-9c8e-0d2b4f6a8c10',
};

function setup() {
  const jwt = new JwtService({
    secret: SECRET,
    signOptions: { algorithm: 'HS256', issuer: ISSUER, audience: AUDIENCE },
    verifyOptions: {
      algorithms: ['HS256'],
      issuer: ISSUER,
      audience: AUDIENCE,
    },
  });
  const values: Record<string, unknown> = {
    ACCESS_TOKEN_TTL_SECONDS: 900,
    REFRESH_TOKEN_TTL_DAYS: 30,
  };
  const config = { get: (k: string) => values[k] } as unknown as ConfigService<
    Env,
    true
  >;
  return { jwt, tokens: new TokenService(jwt, config) };
}

const claims = { role: 'owner', storeId: USER.storeId };

describe('TokenService', () => {
  it('token sah bisa diverifikasi', async () => {
    const { tokens } = setup();
    const p = await tokens.verifyAccess(await tokens.signAccess(USER));
    expect(p).toMatchObject({
      sub: USER.id,
      role: 'owner',
      storeId: USER.storeId,
    });
  });

  it('menolak isi yang dipalsukan (kasir diubah jadi pemilik)', async () => {
    const { tokens } = setup();
    const token = await tokens.signAccess({ ...USER, role: 'cashier' });
    const [header, payload, signature] = token.split('.');
    const forged = JSON.parse(Buffer.from(payload, 'base64url').toString());
    forged.role = 'owner';
    const tampered = [
      header,
      Buffer.from(JSON.stringify(forged)).toString('base64url'),
      signature,
    ].join('.');

    await expect(tokens.verifyAccess(tampered)).rejects.toThrow();
  });

  it('menolak algoritma "none" (tanpa tanda tangan)', async () => {
    const { tokens } = setup();
    const enc = (o: object) =>
      Buffer.from(JSON.stringify(o)).toString('base64url');
    const exp = Math.floor(Date.now() / 1000) + 600;
    const forged = `${enc({ alg: 'none', typ: 'JWT' })}.${enc({
      sub: USER.id,
      ...claims,
      iss: ISSUER,
      aud: AUDIENCE,
      exp,
    })}.`;

    await expect(tokens.verifyAccess(forged)).rejects.toThrow();
  });

  it('menolak algoritma lain walau kuncinya sama (HS384)', async () => {
    const { jwt, tokens } = setup();
    const t = await jwt.signAsync(claims, {
      subject: USER.id,
      expiresIn: 600,
      algorithm: 'HS384',
    });
    await expect(tokens.verifyAccess(t)).rejects.toThrow();
  });

  it('menolak token kedaluwarsa', async () => {
    const { jwt, tokens } = setup();
    const t = await jwt.signAsync(claims, { subject: USER.id, expiresIn: -10 });
    await expect(tokens.verifyAccess(t)).rejects.toThrow();
  });

  it('menolak issuer atau audience yang salah', async () => {
    const { jwt, tokens } = setup();
    const a = await jwt.signAsync(claims, {
      subject: USER.id,
      expiresIn: 600,
      audience: 'aplikasi-lain',
    });
    const b = await jwt.signAsync(claims, {
      subject: USER.id,
      expiresIn: 600,
      issuer: 'penerbit-lain',
    });
    await expect(tokens.verifyAccess(a)).rejects.toThrow();
    await expect(tokens.verifyAccess(b)).rejects.toThrow();
  });

  it('menolak tanda tangan dari kunci lain', async () => {
    const { tokens } = setup();
    const other = new JwtService({
      secret: 'b'.repeat(48),
      signOptions: { algorithm: 'HS256', issuer: ISSUER, audience: AUDIENCE },
    });
    const t = await other.signAsync(claims, {
      subject: USER.id,
      expiresIn: 600,
    });
    await expect(tokens.verifyAccess(t)).rejects.toThrow();
  });

  it('menolak isi dengan bentuk tidak sah (peran asing)', async () => {
    const { jwt, tokens } = setup();
    const t = await jwt.signAsync(
      { role: 'admin', storeId: USER.storeId },
      { subject: USER.id, expiresIn: 600 },
    );
    await expect(tokens.verifyAccess(t)).rejects.toThrow();
  });

  it('refresh token: acak, 64 karakter URL-safe, hash 64 hex', () => {
    const a = TokenService.newRefreshToken();
    const b = TokenService.newRefreshToken();
    expect(a).toMatch(/^[A-Za-z0-9_-]{64}$/);
    expect(a).not.toBe(b);
    expect(TokenService.hashRefreshToken(a)).toMatch(/^[0-9a-f]{64}$/);
    expect(TokenService.hashRefreshToken(a)).toBe(
      TokenService.hashRefreshToken(a),
    );
    expect(TokenService.hashRefreshToken(a)).not.toBe(a);
  });
});
