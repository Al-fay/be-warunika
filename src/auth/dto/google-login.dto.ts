import { Transform } from 'class-transformer';
import { IsOptional, IsString, Length, Matches } from 'class-validator';
import { cleanText, NO_ANGLE_BRACKETS } from '../../common/transforms.js';

export class GoogleLoginDto {
  // Bentuk JWT: tiga bagian base64url dipisah titik
  @IsString({ message: 'Token Google tidak valid' })
  @Length(50, 4096, { message: 'Token Google tidak valid' })
  @Matches(/^[\w-]+\.[\w-]+\.[\w-]+$/, { message: 'Token Google tidak valid' })
  idToken!: string;

  // Hanya dipakai saat akun BARU dibuat. Kosong = "Toko <nama>"
  @IsOptional()
  @Transform(cleanText)
  @IsString()
  @Length(2, 100, { message: 'Nama toko 2-100 karakter' })
  @Matches(NO_ANGLE_BRACKETS, {
    message: 'Nama toko tidak boleh memuat tanda < atau >',
  })
  storeName?: string;

  @IsOptional()
  @Transform(cleanText)
  @IsString()
  @Length(1, 100, { message: 'Nama perangkat 1-100 karakter' })
  @Matches(NO_ANGLE_BRACKETS, { message: 'Nama perangkat tidak valid' })
  deviceName?: string;
}
