import { Module } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtModule } from '@nestjs/jwt';
import type { Env } from '../config/env.js';
import { PasswordService } from './password.service.js';
import { TokenService } from './token.service.js';
import { AuthController } from './auth.controller.js';
import { AuthService } from './auth.service.js';
import { AuthGuard } from './auth.guard.js';
import { RolesGuard } from './roles.js';
import { MailService } from './mail.service.js';
import { OtpService } from './otp.service.js';
import { GoogleService } from './google.service.js';

@Module({
  imports: [
    JwtModule.registerAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService<Env, true>) => {
        const issuer = config.get('JWT_ISSUER', { infer: true });
        const audience = config.get('JWT_AUDIENCE', { infer: true });

        return {
          secret: config.get('JWT_ACCESS_SECRET', { infer: true }),
          signOptions: { algorithm: 'HS256' as const, issuer, audience },
          verifyOptions: {
            // Hanya HS256. Menolak 'none' dan algoritma lain yang dipalsukan
            algorithms: ['HS256' as const],
            issuer,
            audience,
          },
        };
      },
    }),
  ],
  controllers: [AuthController],
  providers: [
    PasswordService,
    TokenService,
    MailService,
    OtpService,
    AuthService,
    AuthGuard,
    RolesGuard,
    GoogleService,
  ],
  exports: [PasswordService, TokenService, AuthGuard, RolesGuard],
})
export class AuthModule {}
