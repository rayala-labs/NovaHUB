/** Accept only absolute HTTPS links. Server-provided URLs are data, never trusted markup. */
export function safeExternalUrl(value: unknown, allowedHosts?: readonly string[]): string | null {
  if (typeof value !== "string" || !value || value.length > 4096) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || !url.hostname || url.username || url.password) return null;
  if (allowedHosts?.length) {
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    const allowed = allowedHosts.some((raw) => {
      const base = raw.toLowerCase().replace(/^\.+|\.+$/g, "");
      return !!base && (host === base || host.endsWith(`.${base}`));
    });
    if (!allowed) return null;
  }
  return url.href;
}
