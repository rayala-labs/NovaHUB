import type { ReactElement } from "react";
import { BRANDING } from "../branding";

/* Brand pieces for the navy sign-in page (AppSignInPage). */

export function BrandMark() {
  return (
    <svg className="signin__mark" viewBox="0 0 40 40" width="44" height="44" aria-hidden="true" focusable="false">
      <defs>
        <filter id="nova-mark-glow" x="-20%" y="-20%" width="140%" height="140%">
          <feDropShadow dx="0" dy="0" stdDeviation="1.4" floodColor="#e0b861" floodOpacity="0.55" />
        </filter>
      </defs>
      <g filter="url(#nova-mark-glow)">
        <rect x="0" y="0" width="40" height="40" rx="10" fill="#24334d" stroke="#e0b861" strokeWidth="1.25" />
        <path d="M20 5.6L23.25 16.75L34.4 20L23.25 23.25L20 34.4L16.75 23.25L5.6 20L16.75 16.75Z" fill="#e0b861" />
        <circle cx="20" cy="20" r="3.25" fill="#24334d" />
      </g>
    </svg>
  );
}

export function CheckIcon() {
  return (
    <svg viewBox="0 0 20 20" width="18" height="18" aria-hidden="true" focusable="false">
      <circle cx="10" cy="10" r="9" fill="rgba(224, 184, 97,0.18)" />
      <path d="M6 10.5l2.6 2.6L14 7.6" fill="none" stroke="var(--brand-gold)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

/** One icon per sign-in highlight, matched to its meaning (24 px line icons on an orange-tinted tile). */
const P = { fill: "none", stroke: "var(--brand-gold)", strokeWidth: 1.8, strokeLinecap: "round" as const, strokeLinejoin: "round" as const };
export const HIGHLIGHT_ICONS: Record<string, ReactElement> = {
  // pulse line: live health
  health: <path {...P} d="M3 12h4l2.2-5 3.6 10 2.4-5H21" />,
  // broadcast: status reporting
  status: <g {...P}><circle cx="12" cy="12" r="2" /><path d="M7.8 7.8a6 6 0 0 0 0 8.4M16.2 7.8a6 6 0 0 1 0 8.4M5 5a10 10 0 0 0 0 14M19 5a10 10 0 0 1 0 14" /></g>,
  // user with magnifier: service desk lookup
  user: <g {...P}><circle cx="9" cy="8" r="3.5" /><path d="M3 20c0-3.3 2.7-6 6-6 1.2 0 2.3.3 3.2.9" /><circle cx="17" cy="16" r="3" /><path d="M19.2 18.2L21.5 20.5" /></g>,
  // bar chart: reports
  reports: <g {...P}><path d="M4 20h16" /><path d="M7 16v-5M12 16V6M17 16v-8" /></g>,
};

export function HighlightIcon({ name }: { name: string }) {
  return (
    <span className="signin__hl-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="20" height="20" focusable="false">{HIGHLIGHT_ICONS[name] ?? HIGHLIGHT_ICONS.health}</svg>
    </span>
  );
}

export function AlertIcon() {
  return (
    <svg viewBox="0 0 20 20" width="18" height="18" aria-hidden="true" focusable="false">
      <circle cx="10" cy="10" r="9" fill="none" stroke="currentColor" strokeWidth="2" />
      <path d="M10 5.5v5.5M10 14.2v.3" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

/** Navy brand panel of the sign-in screen. */
export function SignInBrand() {
  return (
    <aside className="signin__brand" aria-label={BRANDING.product}>
      <svg className="signin__pattern" aria-hidden="true" focusable="false">
        <defs>
          <pattern id="signin-grid" width="28" height="28" patternUnits="userSpaceOnUse">
            <path d="M28 0H0V28" fill="none" stroke="rgba(255,255,255,0.06)" strokeWidth="1" />
          </pattern>
        </defs>
        <rect width="100%" height="100%" fill="url(#signin-grid)" />
      </svg>
      <div className="signin__brand-inner">
        <div className="signin__logo">
          <BrandMark />
          <div className="signin__wordmark">{BRANDING.product}</div>
        </div>
        <div className="signin__hero">
          <h1 className="signin__product">{BRANDING.product}</h1>
          <p className="signin__tagline">{BRANDING.tagline}</p>
          <ul className="signin__highlights">
            {BRANDING.highlights.map((h) => (
              <li key={h.icon}>
                <HighlightIcon name={h.icon} />
                <span>{h.text}</span>
              </li>
            ))}
          </ul>
        </div>
        <p className="signin__legal">{BRANDING.supportNote}</p>
      </div>
    </aside>
  );
}
