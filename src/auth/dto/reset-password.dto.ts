import { Transform } from 'class-transformer';
import { IsEmail, IsString, Matches, MaxLength } from 'class-validator';
import { normalizeEmail } from '../../common/transforms.js';

export class ResetPasswordDto {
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

  // Tanpa Transform: password tidak boleh dipangkas atau diubah.
  // Aturan kekuatannya diperiksa PasswordService
  @IsString({ message: 'Password baru wajib diisi' })
  @MaxLength(128, { message: 'Password terlalu panjang' })
  newPassword!: string;
}
