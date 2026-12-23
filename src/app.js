import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import path from 'node:path';
import { env } from './config/env.js';
import { errorHandler } from './utils/errors.js';
import { createRateLimiter } from './middleware/rateLimit.js';
import authRoutes from './routes/authRoutes.js';
import registerRoutes, { listRegistersHandler } from './routes/registerRoutes.js';
import evidenceRoutes from './routes/evidenceRoutes.js';
import reviewRoutes from './routes/reviewRoutes.js';
import parameterRoutes from './routes/parameterRoutes.js';
import auditorRoutes from './routes/auditorRoutes.js';
import scoringRoutes from './routes/scoringRoutes.js';
import adminRoutes from './routes/adminRoutes.js';
import superAdminRoutes from './routes/superAdminRoutes.js';
import seatRoutes from './routes/seatRoutes.js';
import reportPositionRoutes from './routes/reportPositionRoutes.js';
import fieldChangeRequestRoutes from './routes/fieldChangeRequestRoutes.js';
import { requireAuth, requireTenantContext, assertBranchInScope } from './middleware/auth.js';
import { asyncHandler } from './utils/errors.js';

export function createApp() {
  const app = express();

  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: 'cross-origin' },
    })
  );
  const allowedOrigins = env.corsOrigin
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) return callback(null, true);
        if (allowedOrigins.includes('*') || allowedOrigins.includes(origin)) {
          return callback(null, true);
        }
        if (env.corsAllowVercelPreviews && /^https:\/\/[a-z0-9-]+\.vercel\.app$/i.test(origin)) {
          return callback(null, true);
        }
        return callback(new Error(`CORS origin ${origin} not allowed`));
      },
      credentials: true,
      exposedHeaders: ['ETag', 'X-Idempotent-Replay', 'X-RateLimit-Limit', 'X-RateLimit-Remaining'],
    })
  );
  app.use(morgan('dev'));
  app.use(express.json({ limit: '25mb' }));
  app.use(express.urlencoded({ extended: true }));

  const generalLimiter = createRateLimiter({ maxRequests: 120, bucketName: 'api' });
  const uploadLimiter = createRateLimiter({ maxRequests: 30, bucketName: 'uploads' });

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'branch-compliance-portal-api',
      timestamp: new Date().toISOString(),
    });
  });

  // Serve sample guidance photos
  app.use('/api/samples', express.static(path.resolve(env.sampleDir)));

  app.use('/api/auth', generalLimiter, authRoutes);
  app.use('/api/registers', generalLimiter, registerRoutes);
  app.get(
    '/api/branches/:branchId/register',
    generalLimiter,
    requireAuth,
    requireTenantContext,
    asyncHandler(async (req, res) => {
      await assertBranchInScope(req.auth, req.params.branchId);
      return listRegistersHandler(req, res);
    })
  );
  app.use('/api/evidence', uploadLimiter, evidenceRoutes);
  app.use('/api/review', generalLimiter, reviewRoutes);
  app.use('/api/parameters', generalLimiter, parameterRoutes);
  app.use('/api/auditor', generalLimiter, auditorRoutes);
  app.use('/api/scoring', generalLimiter, scoringRoutes);
  app.use('/api/admin', generalLimiter, adminRoutes);
  app.use('/api/reports', generalLimiter, reportPositionRoutes);
  app.use('/api/field-change-requests', generalLimiter, fieldChangeRequestRoutes);
  app.use('/api/seats', generalLimiter, seatRoutes);
  app.use('/api/super-admin', generalLimiter, superAdminRoutes);

  app.use(errorHandler);
  return app;
}
