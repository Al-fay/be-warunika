import { createParamDecorator, ExecutionContext } from '@nestjs/common';
import type { Request } from 'express';

export type ClientInfo = { ip: string | null; userAgent: string | null };

export const Client = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): ClientInfo => {
    const req = ctx.switchToHttp().getRequest<Request>();
    const ua = String(req.headers['user-agent'] ?? '').slice(0, 255);

    return {
      // req.ip benar hanya kalau TRUST_PROXY_HOPS sudah sesuai (langkah 1)
      ip: req.ip ? req.ip.slice(0, 45) : null,
      userAgent: ua || null,
    };
  },
);
