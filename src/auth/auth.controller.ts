import {
  Body,
  Controller,
  Get,
  HttpCode,
  Post,
  UseGuards,
} from '@nestjs/common';
import { hours, minutes, Throttle } from '@nestjs/throttler';
import { Client, type ClientInfo } from '../common/client.decorator.js';
import { AuthGuard, type AuthUser } from './auth.guard.js';
import { AuthService } from './auth.service.js';
import { CurrentUser } from './current-user.decorator.js';
import { LoginDto } from './dto/login.dto.js';
import { RefreshTokenDto } from './dto/refresh-token.dto.js';
import { RegisterDto } from './dto/register.dto.js';
import { OtpRequestDto } from './dto/otp-request.dto.js';
import { OtpLoginDto } from './dto/otp-login.dto.js';
import { ResetPasswordDto } from './dto/reset-password.dto.js';
import { GoogleLoginDto } from './dto/google-login.dto.js';
import { VerifyRegistrationDto } from './dto/verify-registration.dto.js';

@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthService) {}

  // Membuat toko dan akun: jarang dipakai, jadi batasnya ketat
  @Post('register')
  @HttpCode(202)
  @Throttle({ default: { limit: 5, ttl: hours(1), blockDuration: hours(1) } })
  register(@Body() dto: RegisterDto, @Client() client: ClientInfo) {
    return this.auth.register(dto, client);
  }

  @Post('register/verify')
  @HttpCode(200)
  @Throttle({
    default: { limit: 20, ttl: minutes(15), blockDuration: minutes(15) },
  })
  verifyRegistration(
    @Body() dto: VerifyRegistrationDto,
    @Client() client: ClientInfo,
  ) {
    return this.auth.verifyRegistration(dto, client);
  }

  // 20 percobaan per 15 menit per IP. Perlindungan per akun dilakukan
  // penguncian bertahap di AuthService
  @Post('login')
  @HttpCode(200)
  @Throttle({
    default: { limit: 20, ttl: minutes(15), blockDuration: minutes(15) },
  })
  login(@Body() dto: LoginDto, @Client() client: ClientInfo) {
    return this.auth.login(dto, client);
  }

  @Post('google')
  @HttpCode(200)
  @Throttle({
    default: { limit: 20, ttl: minutes(15), blockDuration: minutes(15) },
  })
  google(@Body() dto: GoogleLoginDto, @Client() client: ClientInfo) {
    return this.auth.loginWithGoogle(dto, client);
  }

  // Respons selalu sama, email terdaftar atau tidak
  @Post('otp/request')
  @HttpCode(202)
  @Throttle({
    default: { limit: 5, ttl: minutes(10), blockDuration: minutes(10) },
  })
  async otpRequest(@Body() dto: OtpRequestDto) {
    await this.auth.requestOtp(dto.email, dto.purpose);
    return {
      message: 'Jika email terdaftar, kode sudah dikirim. Berlaku 10 menit.',
    };
  }

  @Post('otp/login')
  @HttpCode(200)
  @Throttle({
    default: { limit: 20, ttl: minutes(15), blockDuration: minutes(15) },
  })
  otpLogin(@Body() dto: OtpLoginDto, @Client() client: ClientInfo) {
    return this.auth.loginWithOtp(dto, client);
  }

  @Post('password/reset')
  @HttpCode(204)
  @Throttle({
    default: { limit: 10, ttl: minutes(15), blockDuration: minutes(15) },
  })
  async resetPassword(
    @Body() dto: ResetPasswordDto,
    @Client() client: ClientInfo,
  ) {
    await this.auth.resetPassword(dto, client);
  }

  // Dipanggil aplikasi tiap 15 menit sekali per pengguna. Beberapa kasir
  // di satu toko berbagi IP, jadi batasnya longgar
  @Post('refresh')
  @HttpCode(200)
  @Throttle({ default: { limit: 60, ttl: minutes(1) } })
  refresh(@Body() dto: RefreshTokenDto, @Client() client: ClientInfo) {
    return this.auth.refresh(dto.refreshToken, client);
  }

  @Post('logout')
  @HttpCode(204)
  @Throttle({ default: { limit: 30, ttl: minutes(1) } })
  async logout(@Body() dto: RefreshTokenDto, @Client() client: ClientInfo) {
    await this.auth.logout(dto.refreshToken, client);
  }

  @Post('logout-all')
  @HttpCode(204)
  @UseGuards(AuthGuard)
  async logoutAll(@CurrentUser() user: AuthUser, @Client() client: ClientInfo) {
    await this.auth.logoutAll(user.id, client);
  }

  @Get('me')
  @UseGuards(AuthGuard)
  me(@CurrentUser() user: AuthUser) {
    return this.auth.me(user.id);
  }
}
