/**
 * Sign-in / shell branding copy, kept in ONE place (no hard-coded strings in pages).
 * Product data (servers, domain, version, environment) always comes from
 * /api/settings/client-config and /api/settings/servers, never from here.
 */
export const BRANDING = {
  org: "Nova",
  team: "Hub",
  product: "Nova Hub",
  /** Long form for page titles and the about line. */
  productLong: "Nova Hub",
  tagline: "Monitoring and Help Desk for Omnissa Horizon",
  /** Sign-in highlights: what the product really does (icon keys map to SignInPage HIGHLIGHT_ICONS). */
  highlights: [
    { icon: "health", text: "Health" },
    { icon: "status", text: "Monitoring and Teams alerts" },
    { icon: "user", text: "Help Desk" },
    { icon: "reports", text: "Reports" }
  ],
  signInHeading: "Sign in",
  supportNote: "Authorized personnel only. Activity is logged."
} as const;

/** Name of the service-desk workspace (sidebar entry, page title). One place to rename it. */
export const HELP_DESK_LABEL = "Help Desk";
/** Name of the resources area (pools, farms, applications, machines, pods). Change it here only. */
export const ENVIRONMENT_LABEL = "Environment";
