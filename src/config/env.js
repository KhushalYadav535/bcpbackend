import dotenv from 'dotenv';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '../..');

dotenv.config({ path: path.join(rootDir, '.env') });

export const env = {
  port: Number(process.env.PORT || 4000),
  nodeEnv: process.env.NODE_ENV || 'development',
  databaseUrl:
    process.env.DATABASE_URL ||
    'postgresql://bcp_app:bcp_app_password_2026@localhost:5436/branch_compliance',
  migrationDatabaseUrl:
    process.env.MIGRATION_DATABASE_URL ||
    'postgresql://bcp_user:bcp_password@localhost:5436/branch_compliance',
  jwtSecret: process.env.JWT_SECRET || 'bcp-dev-jwt-secret',
  reportSigningSecret:
    process.env.REPORT_SIGNING_SECRET || 'bcp-dev-report-secret',
  evidenceSigningSecret:
    process.env.EVIDENCE_SIGNING_SECRET ||
    process.env.REPORT_SIGNING_SECRET ||
    'bcp-dev-evidence-secret',
  corsOrigin: process.env.CORS_ORIGIN || 'http://localhost:3000',
  corsAllowVercelPreviews:
    process.env.CORS_ALLOW_VERCEL_PREVIEWS === 'true' ||
    (process.env.NODE_ENV || 'development') !== 'production',
  allowDemoAuth:
    process.env.ALLOW_DEMO_AUTH === 'true' ||
    (process.env.NODE_ENV || 'development') !== 'production',
  showDevOtpHint:
    process.env.ENABLE_DEV_OTP_HINT === 'true' ||
    process.env.ALLOW_DEMO_AUTH === 'true' ||
    (process.env.NODE_ENV || 'development') !== 'production',
  uploadDir: path.resolve(rootDir, process.env.UPLOAD_DIR || './storage/evidence'),
  quarantineDir: path.resolve(rootDir, process.env.QUARANTINE_DIR || './storage/quarantine'),
  reportDir: path.resolve(rootDir, process.env.REPORT_DIR || './storage/reports'),
  chunkDir: path.resolve(rootDir, process.env.CHUNK_DIR || './storage/chunks'),
  sampleDir: path.resolve(rootDir, process.env.SAMPLE_DIR || './storage/samples'),
  exportDir: path.resolve(rootDir, process.env.EXPORT_DIR || './storage/exports'),
  ssoOidcIssuer: process.env.SSO_OIDC_ISSUER || 'https://sso.demo-bank.internal/oidc',
  ssoSamlEntityId:
    process.env.SSO_SAML_ENTITY_ID || 'https://bcp.demo-bank.internal/saml/metadata',
  smtpHost: process.env.SMTP_HOST || '',
  smtpPort: Number(process.env.SMTP_PORT || 587),
  smtpUser: process.env.SMTP_USER || '',
  smtpPass: process.env.SMTP_PASS || '',
  smtpFrom: process.env.SMTP_FROM || 'compliance-alerts@demobank.in',
  smsWebhookUrl: process.env.SMS_WEBHOOK_URL || '',
  clamavHost: process.env.CLAMAV_HOST || '',
  clamavPort: Number(process.env.CLAMAV_PORT || 3310),
  s3Endpoint: process.env.S3_ENDPOINT || '',
  s3QuarantineBucket: process.env.S3_QUARANTINE_BUCKET || 'bcp-quarantine',
  s3EvidenceBucket: process.env.S3_EVIDENCE_BUCKET || 'bcp-evidence-worm',
  enableBackgroundJobs: process.env.ENABLE_BACKGROUND_JOBS !== 'false',
  minMobileVersion: process.env.MIN_MOBILE_VERSION || '1.0.0',
  latestMobileVersion: process.env.LATEST_MOBILE_VERSION || '1.0.0',
};
