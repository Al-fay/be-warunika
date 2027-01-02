import { Transform } from 'class-transformer';
import { IsEmail, IsIn, MaxLength } from 'class-validator';
import { normalizeEmail } from '../../common/transforms.js';
import type { OtpPurpose } from '../../db/schema.js';

export class OtpRequestDto {
  @Transform(normalizeEmail)
  @IsEmail(
    { allow_utf8_local_part: false },
    { message: 'Format email tidak valid' },
  )
  @MaxLength(254, { message: 'Format email tidak valid' })
  email!: string;

  @IsIn(['login', 'reset_password', 'verify_email'], {
    message: 'Keperluan tidak valid',
  })
  purpose!: OtpPurpose;
}
