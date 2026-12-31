/** Placeholder shapes while data loads: same footprint as the content, so nothing jumps when it arrives. */
type Props = { rows?: number; variant?: "lines" | "card" | "page" | "inline"; label?: string };

export function Skeleton({ rows = 3, variant = "lines", label = "Loading" }: Props) {
  if (variant === "inline") return <span className="skel skel--inline" role="status" aria-label={label} />;
  if (variant === "page") {
    return (
      <div className="panel skel-page" role="status" aria-label={label} aria-busy="true">
        <div className="skel skel--title" />
        <div className="skel-strip">
          {[0, 1, 2, 3].map((i) => <div key={i} className="skel skel--stat" />)}
        </div>
        <div className="card skel-card">{Array.from({ length: 6 }, (_, i) => <div key={i} className="skel skel--line" style={{ width: `${92 - (i % 3) * 14}%` }} />)}</div>
      </div>
    );
  }
  const lines = Array.from({ length: rows }, (_, i) => <div key={i} className="skel skel--line" style={{ width: `${94 - (i % 3) * 16}%` }} />);
  return variant === "card"
    ? <div className="card skel-card" role="status" aria-label={label} aria-busy="true">{lines}</div>
    : <div className="skel-lines" role="status" aria-label={label} aria-busy="true">{lines}</div>;
}
