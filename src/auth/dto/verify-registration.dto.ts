import { Transform } from 'class-transformer';
import {
  IsEmail,
  IsOptional,
  IsString,
  Length,
  Matches,
  MaxLength,
} from 'class-validator';
import {
  cleanText,
  NO_ANGLE_BRACKETS,
  normalizeEmail,
} from '../../common/transforms.js';

export class VerifyRegistrationDto {
  @Transform(normalizeEmail)
  @IsEmail(
    { allow_utf8_local_part: false },
    { message: 'Format email tidak valid' },
  )
  @MaxLength(254, { message: 'Format email tidak valid' })
  email!: string;

  @IsString({ message: 'Kode harus 6 angka' })
  @Matches(/^\d{6}$/, { message: 'Kode harus 6 angka' })
  code!: string;

  // Password yang diketik saat mendaftar. Tanpa Transform
  @IsString({ message: 'Password wajib diisi' })
  @MaxLength(128, { message: 'Password terlalu panjang' })
  password!: string;

  @IsOptional()
  @Transform(cleanText)
  @IsString()
  @Length(1, 100, { message: 'Nama perangkat 1-100 karakter' })
  @Matches(NO_ANGLE_BRACKETS, { message: 'Nama perangkat tidak valid' })
  deviceName?: string;
}
