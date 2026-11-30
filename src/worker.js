import { runMigrations } from './db/migrate.js';
import { runComplianceHousekeeping } from './services/jobsService.js';

async function startWorker() {
  await runMigrations();
  console.log('[bcp-worker] Dedicated background compliance & report worker started');
  await runComplianceHousekeeping().catch((err) =>
    console.error('[bcp-worker] Initial pass failed:', err)
  );
  setInterval(() => {
    runComplianceHousekeeping().catch((err) =>
      console.error('[bcp-worker] Periodic pass failed:', err)
    );
  }, 15000);
}

startWorker().catch((err) => {
  console.error('[bcp-worker] Fatal startup error:', err);
  process.exit(1);
});
