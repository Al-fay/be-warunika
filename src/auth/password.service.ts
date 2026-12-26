import { Injectable, OnModuleInit } from '@nestjs/common';
import * as bcrypt from 'bcrypt';
import { randomBytes } from 'node:crypto';

const COMMON_CORES = new Set([
  'password',
  'passwordku',
  'katasandi',
  'katakunci',
  'rahasia',
  'qwerty',
  'qwertyuiop',
  'asdfghjkl',
  'zxcvbnm',
  'iloveyou',
  'sayangku',
  'indonesia',
  'admin',
  'administrator',
  'admin123',
  'welcome',
  'letmein',
  'login',
  'kasir',
  'warunika',
  'warung',
  '123456',
  '12345678',
  'senin123',
  'selasa123',
  'rabu12345',
  'kamis123',
  'jumat123',
  'sabtu123',
  'minggu123',
]);

@Injectable()
export class PasswordService implements OnModuleInit {
  static readonly ROUNDS = 12;
  static readonly MAX_BYTES = 72; // batas bcrypt. Selebihnya DIPOTONG diam-diam
  static readonly MIN_LENGTH = 10;

  private dummyHash = '';

  async onModuleInit() {
    // Hash palsu dengan biaya yang sama persis. Dipakai saat email tidak terdaftar,
    // supaya waktu respons tidak membocorkan apakah sebuah email ada
    this.dummyHash = await bcrypt.hash(
      randomBytes(16).toString('hex'),
      PasswordService.ROUNDS,
    );
  }

  // Bentuk Unicode yang berbeda (é satu karakter vs e + aksen) dianggap sama.
  // Dipakai di semua fungsi, jadi register dan login selalu konsisten
  private normalize(plain: string): string {
    return plain.normalize('NFKC');
  }

  private bytes(pw: string): number {
    return Buffer.byteLength(pw, 'utf8');
  }

  async hash(plain: string): Promise<string> {
    const pw = this.normalize(plain);

    if (this.bytes(pw) > PasswordService.MAX_BYTES) {
      // Kesalahan pemrograman, bukan kesalahan pengguna: validate() harus dipanggil dulu
      throw new Error('Password melebihi 72 byte');
    }
    return bcrypt.hash(pw, PasswordService.ROUNDS);
  }

  /**
   * [hash] boleh null (email tidak ditemukan). Fungsi ini TETAP menjalankan
   * satu perbandingan penuh, lalu mengembalikan false.
   */
  async verify(plain: string, hash: string | null): Promise<boolean> {
    const pw = this.normalize(plain);
    const tooLong = this.bytes(pw) > PasswordService.MAX_BYTES;

    try {
      // Password lebih dari 72 byte DITOLAK. Kalau tidak, bcrypt memotongnya dan
      // "a"*72 + "apa saja" akan dianggap sama dengan "a"*72
      const match = await bcrypt.compare(
        tooLong ? '' : pw,
        hash ?? this.dummyHash,
      );
      return match && hash !== null && !tooLong;
    } catch {
      return false; // hash di database rusak: anggap salah, jangan crash
    }
  }

  // true kalau hash dibuat dengan cost lebih rendah dari sekarang
  needsRehash(hash: string): boolean {
    try {
      return bcrypt.getRounds(hash) < PasswordService.ROUNDS;
    } catch {
      return false;
    }
  }

  /** Mengembalikan pesan kesalahan, atau null kalau password diterima */
  validate(plain: string, ctx: { email?: string } = {}): string | null {
    const pw = this.normalize(plain);

    if (this.bytes(pw) > PasswordService.MAX_BYTES) {
      return 'Password terlalu panjang. Maksimal 72 byte (huruf biasa 1 byte, emoji bisa 4 byte)';
    }
    if ([...pw].length < PasswordService.MIN_LENGTH) {
      return `Password minimal ${PasswordService.MIN_LENGTH} karakter`;
    }
    if (/^\d+$/.test(pw)) {
      return 'Password tidak boleh hanya berisi angka';
    }
    if (new Set(pw).size < 4) {
      return 'Password terlalu mudah ditebak';
    }

    const core = pw.toLowerCase().replace(/[^a-z]/g, '');
    if (COMMON_CORES.has(core)) {
      return 'Password terlalu umum, pilih yang lebih unik';
    }

    const local = ctx.email?.split('@')[0]?.toLowerCase() ?? '';
    if (local.length >= 4 && pw.toLowerCase().includes(local)) {
      return 'Password tidak boleh memuat bagian depan email';
    }
    return null;
  }
}
