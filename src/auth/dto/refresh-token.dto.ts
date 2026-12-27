import { IsString, Matches } from 'class-validator';

export class RefreshTokenDto {
  // Persis format token kita: 64 karakter base64url
  @IsString({ message: 'Token tidak valid' })
  @Matches(/^[A-Za-z0-9_-]{64}$/, { message: 'Token tidak valid' })
  refreshToken!: string;
}
