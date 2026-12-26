import * as bcrypt from 'bcrypt';
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { PasswordService } from './password.service.js';

describe('PasswordService', () => {
  // bcrypt cost 12 sengaja lambat (sekitar 0,2-0,4 detik per hash)
  vi.setConfig({
    testTimeout: 30_000,
  });

  let service: PasswordService;

  beforeAll(async () => {
    service = new PasswordService();
    await service.onModuleInit();
  });

  it('memakai bcrypt dengan cost 12', async () => {
    const hash = await service.hash('Kopi-Senja-2026!');
    expect(hash.startsWith('$2b$12$')).toBe(true);
  });

  it('password sama menghasilkan hash berbeda (salt acak)', async () => {
    const a = await service.hash('Kopi-Senja-2026!');
    const b = await service.hash('Kopi-Senja-2026!');
    expect(a).not.toBe(b);
  });

  it('verify: benar dan salah', async () => {
    const hash = await service.hash('Kopi-Senja-2026!');
    expect(await service.verify('Kopi-Senja-2026!', hash)).toBe(true);
    expect(await service.verify('kopi-senja-2026!', hash)).toBe(false);
  });

  it('verify tanpa hash (email tidak terdaftar) selalu false tanpa error', async () => {
    expect(await service.verify('apa-saja-1234', null)).toBe(false);
  });

  it('menolak password lebih dari 72 byte, tidak memotong diam-diam', async () => {
    const hash = await service.hash('a'.repeat(72));
    // Kalau dipotong bcrypt, "a"*72 + "XYZ" akan cocok dengan hash di atas
    expect(await service.verify('a'.repeat(72) + 'XYZ', hash)).toBe(false);
    await expect(service.hash('a'.repeat(73))).rejects.toThrow();
  });

  it('batas dihitung dalam byte, bukan karakter', () => {
    // 40 karakter, tetapi 80 byte
    expect(service.validate('é'.repeat(40))).toMatch(/72 byte/);
  });

  it('aturan password', () => {
    expect(service.validate('Pendek1!')).toMatch(/minimal 10/);
    expect(service.validate('1234567890')).toMatch(/hanya berisi angka/);
    expect(service.validate('aaaaaaaaaaaa')).toMatch(/mudah ditebak/);
    expect(service.validate('Password123!')).toMatch(/terlalu umum/);
    expect(
      service.validate('budi-santoso-99', { email: 'budi.santoso@mail.com' }),
    ).toBeNull();
    expect(
      service.validate('xx-budi.santoso-xx', {
        email: 'budi.santoso@mail.com',
      }),
    ).toMatch(/email/);
    expect(service.validate('Kopi-Senja-2026!')).toBeNull();
  });

  it('needsRehash: true untuk cost lebih rendah', async () => {
    const weak = await bcrypt.hash('x', 10);
    expect(service.needsRehash(weak)).toBe(true);
    expect(service.needsRehash(await service.hash('Kopi-Senja-2026!'))).toBe(
      false,
    );
    expect(service.needsRehash('bukan-hash')).toBe(false);
  });
});
