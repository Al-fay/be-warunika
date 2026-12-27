import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import type { Request } from 'express';
import type { UserRole } from '../db/schema.js';
import { TokenService } from './token.service.js';

export type AuthUser = { id: string; role: UserRole; storeId: string };
export type AuthedRequest = Request & { user?: AuthUser };

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(private readonly tokens: TokenService) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const req = ctx.switchToHttp().getRequest<AuthedRequest>();
    const [scheme, token] = (req.headers.authorization ?? '').split(' ');

    if (scheme !== 'Bearer' || !token || token.length > 2048) {
      throw new UnauthorizedException();
    }

    try {
      const p = await this.tokens.verifyAccess(token);
      req.user = { id: p.sub, role: p.role, storeId: p.storeId };
      return true;
    } catch {
      // Sengaja seragam: kedaluwarsa, palsu, dan salah format tidak dibedakan
      throw new UnauthorizedException();
    }
  }
}
