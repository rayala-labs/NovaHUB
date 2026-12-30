import { ct } from "../utils/ct";
import { useEffect, useState } from "react";
import { poll } from "../utils/poll";
import { fetchEnvironmentStatus, peek } from "../api/client";
import type { EnvironmentStatus, ReachLevel } from "../api/reachTypes";
import { useCan } from "../appAuthContext";
import { inScope, useScope } from "../scope";

const REFRESH_MS = 60_000;

const HEADLINE: Record<ReachLevel, string> = {
  ok: "Horizon is healthy",
  warn: "Horizon has warnings",
  down: "Horizon has an outage",
  unknown: "Horizon status unknown"
};

const PILL: Record<ReachLevel, string> = { ok: "spill-ok", warn: "spill-warn", down: "spill-bad", unknown: "spill-none" };

/**
 * Environment status for the help desk: one banner and a chip per pod. No component detail and no links into
 * infrastructure pages unless the user can read infrastructure health.
 */
export function EnvironmentStatusBanner() {
  const can = useCan();
  const scope = useScope();
  const allowed = can("health.summary") || can("infrastructure.read");
  const [data, setData] = useState<EnvironmentStatus | null>(() => peek(fetchEnvironmentStatus) ?? null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!allowed) return;
    let stop = false;
    const tick = async () => {
      try {
        const r = await fetchEnvironmentStatus();
        if (!stop) {
          setData(r);
          setError(null);
        }
      } catch (e) {
        if (!stop) setError(e instanceof Error ? e.message : String(e));
      }
    };
    void tick();
    const end = poll(() => void tick(), REFRESH_MS);
    return () => {
      stop = true;
      end();
    };
  }, [allowed]);

  if (!allowed) return null;
  const pods = (data?.pods ?? []).filter((p) => inScope(scope, p.podId ?? p.podName ?? null));
  const level: ReachLevel = pods.some((p) => p.level === "down")
    ? "down"
    : pods.some((p) => p.level === "warn")
      ? "warn"
      : pods.length && pods.every((p) => p.level === "ok")
        ? "ok"
        : "unknown";
  const linkHealth = can("infrastructure.read");

  return (
    <section className={`hd-status hd-status--${level}`} aria-live="polite" aria-label="Environment status">
      <div className="hd-status__main">
        <span className={`hd-status__dot hd-status__dot--${level}`} aria-hidden="true" />
        <div>
          <div className="hd-status__headline">{error && !data ? "Environment status isn't available" : HEADLINE[level]}</div>
          <div className="hd-status__meta">
            {error && !data ? error : data ? `Updated ${ct(data.generatedAtCt)}` : "Checking pods..."}
          </div>
        </div>
        {linkHealth ? (
          <a className="hd-status__link" href="#/dashboard">
            Open Dashboard
          </a>
        ) : null}
      </div>
      {pods.length ? (
        <ul className="hd-status__chips">
          {pods.map((p) => (
            <li key={p.podId} className={`spill ${PILL[p.level] ?? "spill-none"}`} title={p.summary}>
              <strong>{p.podName}</strong>
              <span className="hd-status__chip-text">{p.summary}</span>
            </li>
          ))}
        </ul>
      ) : !data && !error ? (
        <ul className="hd-status__chips" aria-hidden="true">
          <li className="skel hd-status__chip-skel" />
          <li className="skel hd-status__chip-skel" />
        </ul>
      ) : null}
    </section>
  );
}
