import { useRef } from "react";

/** Browse uploads the file from this browser (works for mapped drives like H:); Server path is for local/UNC
 * files the Hub service can read. A chosen file wins; typing a path clears it. */
export function FileOrPath({ file, path, accept, placeholder, disabled, onFile, onPath }: {
  file: File | null; path: string; accept: string; placeholder: string; disabled?: boolean;
  onFile: (f: File | null) => void; onPath: (p: string) => void;
}) {
  const ref = useRef<HTMLInputElement>(null);
  return (
    <div className="fp">
      <div className="fp__col"><span className="muted small">File</span>
        <span className="fp__pick">
          <button type="button" className="btn btn--sm" disabled={disabled} onClick={() => ref.current?.click()}>Browse…</button>
          <span className={file ? "fp__name" : "fp__name muted"} title={file?.name}>{file ? `${file.name} · ${size(file.size)}` : "No file chosen"}</span>
          {file ? <button type="button" className="btn btn--ghost btn--sm" disabled={disabled} aria-label="Clear file" onClick={() => { onFile(null); if (ref.current) ref.current.value = ""; }}>✕</button> : null}
          <input ref={ref} type="file" hidden accept={accept} onChange={(e) => { const f = e.target.files?.[0] ?? null; onFile(f); if (f) onPath(""); }} />
        </span></div>
      <label className="fp__col"><span className="muted small">Server path (optional)</span>
        <input className="input" value={path} disabled={disabled} spellCheck={false} placeholder={placeholder}
          onChange={(e) => { onPath(e.target.value); if (e.target.value && file) { onFile(null); if (ref.current) ref.current.value = ""; } }} /></label>
    </div>
  );
}
function size(n: number) {
  return n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(1)} GB` : n >= 1024 ** 2 ? `${(n / 1024 ** 2).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`;
}
