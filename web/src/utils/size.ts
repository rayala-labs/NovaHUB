/** Byte count as "412 KB" / "1.8 MB" (one shared formatter). */
export const mb = (n?: number | null) => (n == null ? "—" : n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
