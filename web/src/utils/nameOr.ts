/** A display name, never a raw GUID/opaque id: falls back to the id only when it reads like a name. */
const OPAQUE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^[A-Za-z0-9+/_=-]{24,}$/i;
export function nameOr(name: string | null | undefined, id: string | null | undefined, fallback = "-"): string {
  if (name) return name;
  if (id && !OPAQUE.test(id)) return id;
  return fallback;
}
