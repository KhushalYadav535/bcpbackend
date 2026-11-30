import fs from 'node:fs/promises';
import path from 'node:path';
import sharp from 'sharp';
import { env } from '../config/env.js';

export async function renderSampleImageBuffer({ title, subtitle, badgeColor = '#1E3A8A', stamp = '' }) {
  const safeTitle = String(title).replace(/&/g, '&amp;').replace(/</g, '&lt;');
  const safeSub = String(subtitle).replace(/&/g, '&amp;').replace(/</g, '&lt;');
  const safeStamp = String(stamp).replace(/&/g, '&amp;').replace(/</g, '&lt;');

  const svg = `
  <svg width="960" height="640" xmlns="http://www.w3.org/2000/svg">
    <defs>
      <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#F8FAFC"/>
        <stop offset="100%" stop-color="#E2E8F0"/>
      </linearGradient>
    </defs>
    <rect width="960" height="640" fill="url(#bg)"/>
    <rect x="40" y="40" width="880" height="560" rx="24" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="3"/>
    <rect x="40" y="40" width="880" height="92" rx="24" fill="${badgeColor}"/>
    <text x="80" y="96" font-family="Arial, sans-serif" font-size="30" font-weight="bold" fill="#FFFFFF">${safeTitle}</text>
    <text x="80" y="180" font-family="Arial, sans-serif" font-size="22" fill="#334155">${safeSub}</text>
    <rect x="80" y="220" width="800" height="250" rx="16" fill="#F1F5F9" stroke="#94A3B8" stroke-dasharray="10 6" stroke-width="2"/>
    <circle cx="200" cy="345" r="56" fill="#DBEAFE"/>
    <path d="M180 345 L196 361 L224 328" stroke="#1D4ED8" stroke-width="8" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
    <text x="290" y="335" font-family="Arial, sans-serif" font-size="24" font-weight="bold" fill="#0F172A">RBI Branch Inspection Reference</text>
    <text x="290" y="374" font-family="Arial, sans-serif" font-size="18" fill="#475569">Clear unobstructed frame • Readable signage • Branch seal visible</text>
    ${
      safeStamp
        ? `<rect x="40" y="510" width="880" height="90" fill="#0F172A" opacity="0.9"/>
           <text x="70" y="562" font-family="monospace" font-size="18" fill="#38BDF8">${safeStamp}</text>`
        : ''
    }
  </svg>`;

  return sharp(Buffer.from(svg)).jpeg({ quality: 90 }).toBuffer();
}

export async function ensureSampleImages() {
  await fs.mkdir(env.sampleDir, { recursive: true });
  const sampleSpecs = [
    { file: 'sample-kyc.jpg', title: 'KYC & AML Notice Board', subtitle: 'Bilingual RBI KYC display at entrance counter', color: '#1E3A8A' },
    { file: 'sample-vault.jpg', title: 'Cash Vault Dual-Custody', subtitle: 'Biometric lock & dual-key register verification', color: '#0F766E' },
    { file: 'sample-locker.jpg', title: 'Safe Deposit Locker Room', subtitle: 'Smoke detector & locker register inspection', color: '#4338CA' },
    { file: 'sample-atm.jpg', title: 'On-Site ATM Security', subtitle: 'Pin-pad anti-skimming & active CCTV view', color: '#0369A1' },
    { file: 'sample-fire.jpg', title: 'Fire Extinguisher Gauge', subtitle: 'Green pressure zone & current refill tag', color: '#B45309' },
    { file: 'sample-grievance.jpg', title: 'Ombudsman Grievance Display', subtitle: 'RBI Integrated Ombudsman Scheme toll-free signage', color: '#1D4ED8' },
  ];

  for (const sp of sampleSpecs) {
    const dest = path.join(env.sampleDir, sp.file);
    try {
      await fs.access(dest);
    } catch {
      const buf = await renderSampleImageBuffer({
        title: sp.title,
        subtitle: sp.subtitle,
        badgeColor: sp.color,
      });
      await fs.writeFile(dest, buf);
    }
  }
}
