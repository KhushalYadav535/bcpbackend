import { createApp } from './app.js';
import { env } from './config/env.js';
import { runMigrations } from './db/migrate.js';
import { ensureSampleImages } from './services/sampleService.js';
import { startBackgroundJobs } from './services/jobsService.js';

async function bootstrap() {
  await runMigrations();
  await ensureSampleImages();
  const app = createApp();
  app.listen(env.port, () => {
    console.log(`[bcp-api] Listening on http://localhost:${env.port}`);
    if (env.enableBackgroundJobs) {
      startBackgroundJobs();
      console.log('[bcp-api] Background compliance & report jobs started');
    }
  });
}

bootstrap().catch((err) => {
  console.error('[bcp-api] Fatal startup error:', err);
  process.exit(1);
});
