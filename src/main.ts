import { ValidationPipe } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import type { NextFunction, Request, Response } from 'express';
import helmet from 'helmet';
import { AppModule } from './app.module.js';
import type { Env } from './config/env.js';

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  const config = app.get<ConfigService<Env, true>>(ConfigService);

  // 1. Alamat IP klien yang benar. Pembatas laju bergantung pada ini
  const hops = config.get('TRUST_PROXY_HOPS', { infer: true });
  app.set('trust proxy', hops > 0 ? hops : false);

  // 2. Header keamanan. API ini hanya mengirim JSON, jadi kebijakan konten
  //    dibuat paling ketat: tidak ada skrip, gambar, atau iframe yang boleh dimuat
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] },
      },
      referrerPolicy: { policy: 'no-referrer' },
      crossOriginResourcePolicy: { policy: 'same-site' },
    }),
  );

  // 3. Respons berisi token dan data pribadi: jangan pernah disimpan di cache
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // 4. Batas ukuran body JSON. Permintaan login tidak butuh lebih dari beberapa KB
  app.useBodyParser('json', { limit: '50kb' });

  // 5. CORS hanya untuk web yang disebutkan. Aplikasi mobile tidak butuh CORS
  const origins = config.get('CORS_ORIGINS', { infer: true });
  if (origins.length > 0) {
    app.enableCors({
      origin: origins,
      methods: ['GET', 'POST', 'PATCH', 'DELETE'],
      allowedHeaders: ['Content-Type', 'Authorization'],
      maxAge: 600,
    });
  }

  // 6. Validasi input untuk semua endpoint
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true, // field yang tidak dikenal dibuang
      forbidNonWhitelisted: true, // ...dan ditolak, supaya tidak ada field siluman (mass assignment)
      transform: true,
      stopAtFirstError: true,
      // Jangan mengembalikan nilai kiriman pengguna di pesan error.
      // Nilai itu bisa berupa password
      validationError: { target: false, value: false },
    }),
  );

  app.enableShutdownHooks();
  await app.listen(config.get('PORT', { infer: true }), '0.0.0.0');
}

void bootstrap();
