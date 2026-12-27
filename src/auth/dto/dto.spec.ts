import { BadRequestException, ValidationPipe } from '@nestjs/common';
import { RegisterDto } from './register.dto.js';

const pipe = new ValidationPipe({
  whitelist: true,
  forbidNonWhitelisted: true,
  transform: true,
  stopAtFirstError: true,
  validationError: { target: false, value: false },
});

const run = (body: unknown) =>
  pipe.transform(body, { type: 'body', metatype: RegisterDto });

const valid = {
  storeName: 'Kopi Senja',
  name: 'Alfay',
  email: 'owner@mail.com',
  password: 'Kopi-Senja-2026!',
};

describe('RegisterDto', () => {
  it('menerima data sah, email dinormalkan, teks dibersihkan', async () => {
    const out = (await run({
      ...valid,
      email: '  Owner@Mail.COM ',
      storeName: '  Kopi\u0000 Senja  ',
    })) as RegisterDto;

    expect(out.email).toBe('owner@mail.com');
    expect(out.storeName).toBe('Kopi Senja');
  });

  it('password tidak diubah sama sekali (spasi tetap)', async () => {
    const out = (await run({
      ...valid,
      password: '  spasi di pinggir 1  ',
    })) as RegisterDto;
    expect(out.password).toBe('  spasi di pinggir 1  ');
  });

  it('menolak tanda < dan > (anti XSS)', async () => {
    await expect(
      run({ ...valid, storeName: '<script>alert(1)</script>' }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(
      run({ ...valid, name: 'Budi<img src=x>' }),
    ).rejects.toBeInstanceOf(BadRequestException);
  });

  it('menolak field tambahan (mass assignment)', async () => {
    await expect(run({ ...valid, role: 'owner' })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(run({ ...valid, isActive: true })).rejects.toBeInstanceOf(
      BadRequestException,
    );
  });

  it('menolak tipe yang salah, termasuk objek (injeksi operator)', async () => {
    await expect(run({ ...valid, email: { $ne: '' } })).rejects.toBeInstanceOf(
      BadRequestException,
    );
    await expect(
      run({ ...valid, password: ['a', 'b'] }),
    ).rejects.toBeInstanceOf(BadRequestException);
  });

  it('pesan error TIDAK memuat nilai yang dikirim (password tidak bocor)', async () => {
    const secretPassword = 'RahasiaBanget-123-' + 'x'.repeat(200); // terlalu panjang -> ditolak

    try {
      await run({ ...valid, password: secretPassword });
      throw new Error('seharusnya ditolak');
    } catch (e) {
      expect(e).toBeInstanceOf(BadRequestException);
      const body = JSON.stringify((e as BadRequestException).getResponse());
      expect(body).not.toContain('RahasiaBanget');
    }
  });

  it('menolak email tidak valid dan terlalu panjang', async () => {
    await expect(
      run({ ...valid, email: 'bukan-email' }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(
      run({ ...valid, email: 'a'.repeat(250) + '@mail.com' }),
    ).rejects.toBeInstanceOf(BadRequestException);
  });
});
