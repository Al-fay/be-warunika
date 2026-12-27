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

export class RegisterDto {
  @Transform(cleanText)
  @IsString({ message: 'Nama toko wajib diisi' })
  @Length(2, 100, { message: 'Nama toko 2-100 karakter' })
  @Matches(NO_ANGLE_BRACKETS, {
    message: 'Nama toko tidak boleh memuat tanda < atau >',
  })
  storeName!: string;

  @Transform(cleanText)
  @IsString({ message: 'Nama wajib diisi' })
  @Length(2, 100, { message: 'Nama 2-100 karakter' })
  @Matches(NO_ANGLE_BRACKETS, {
    message: 'Nama tidak boleh memuat tanda < atau >',
  })
  name!: string;

  @Transform(normalizeEmail)
  @IsEmail(
    { allow_utf8_local_part: false },
    { message: 'Format email tidak valid' },
  )
  @MaxLength(254, { message: 'Email terlalu panjang' })
  email!: string;

  // Sengaja TANPA Transform: password tidak boleh dipangkas atau diubah.
  // Aturan kekuatan dan batas 72 byte diperiksa PasswordService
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
