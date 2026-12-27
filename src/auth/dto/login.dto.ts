import { Transform } from 'class-transformer';
import {
  IsEmail,
  IsOptional,
  IsString,
  Length,
  Matches,
  MaxLength,
  MinLength,
} from 'class-validator';
import {
  cleanText,
  NO_ANGLE_BRACKETS,
  normalizeEmail,
} from '../../common/transforms.js';

export class LoginDto {
  @Transform(normalizeEmail)
  @IsEmail(
    { allow_utf8_local_part: false },
    { message: 'Format email tidak valid' },
  )
  @MaxLength(254, { message: 'Format email tidak valid' })
  email!: string;

  // Di login tidak ada aturan kekuatan. Hanya wajib terisi dan tidak raksasa
  @IsString({ message: 'Password wajib diisi' })
  @MinLength(1, { message: 'Password wajib diisi' })
  @MaxLength(128, { message: 'Email atau password salah' })
  password!: string;

  @IsOptional()
  @Transform(cleanText)
  @IsString()
  @Length(1, 100, { message: 'Nama perangkat 1-100 karakter' })
  @Matches(NO_ANGLE_BRACKETS, { message: 'Nama perangkat tidak valid' })
  deviceName?: string;
}
