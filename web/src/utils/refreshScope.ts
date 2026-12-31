export function scopeOf(hash: string) {
  return hash.replace(/^#\/?/, "").split("?")[0] || "dashboard";
}

/** Refresh lives only on live-status views; Settings and other static config pages and Reports (own date controls) have none. */
export const LIVE_REFRESH_SCOPES: RegExp[] = [
  /^dashboard$/,
  /^monitoring(\/(status|health|tiles))?$/,
  /^environment(\/(pods|sites|machines))?$/,
  /^(connection-servers|uags|vcenters)$/,
  /^c\/(cs|uag|vcenter|pod|site|machine)\//,
  /^problem-machines$/,
  /^helpdesk(\/(lookup|accounts|user|session|machine|events)(\/.*)?)?$/,
  /^alarms(\/active)?$/,
  /^reports\/certificates$/,
  /^directory(\/(service-accounts|account)(\/.*)?)?$/
];
export function isLiveScope(scope: string) {
  return LIVE_REFRESH_SCOPES.some((r) => r.test(scope));
}

