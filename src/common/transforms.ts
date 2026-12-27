import type { TransformFnParams } from 'class-transformer';

/** Teks bebas: Unicode disamakan, karakter kontrol dibuang, spasi pinggir dipangkas */
export const cleanText = ({ value }: TransformFnParams): unknown =>
  typeof value === 'string'
    ? // eslint-disable-next-line no-control-regex
      value
        .normalize('NFC')
        .replace(/[\u0000-\u001F\u007F]/g, '')
        .trim()
    : value;

export const normalizeEmail = ({ value }: TransformFnParams): unknown =>
  typeof value === 'string' ? value.trim().toLowerCase() : value;

// Lapisan tambahan terhadap XSS bila datanya kelak tampil di halaman web.
// Pertahanan utamanya tetap meng-escape saat menampilkan, bukan di sini
export const NO_ANGLE_BRACKETS = /^[^<>]*$/;
