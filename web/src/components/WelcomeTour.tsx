import { useState } from "react";
import { BRANDING } from "../branding";
import { hashFor } from "../nav";
import "../styles/about.css";

type Step = { title: string; href?: string; cta?: string; setup?: boolean };

const STEPS: Step[] = [
  {
    title: `Welcome to ${BRANDING.product}`
  },
  {
    title: "1. Add a read-only service account",
    href: "#/settings/components/credentials",
    cta: "Open Credential sets",
    setup: true
  },
  {
    title: "2. Add Connection Servers",
    href: "#/settings/components/cs",
    cta: "Open Connection Servers",
    setup: true
  },
  {
    title: "Dashboard & Alarms",
    href: hashFor({ page: "dashboard" }),
    cta: "Open Dashboard"
  },
  {
    title: "Infrastructure & Environment",
    href: hashFor({ page: "connection-servers" }),
    cta: "Open Connection Servers"
  },
  {
    title: "Help Desk",
    href: hashFor({ page: "helpdesk" }),
    cta: "Open Help Desk"
  },
  {
    title: "Monitoring & Settings",
    href: hashFor({ page: "monitoring", tab: "status" }),
    cta: "Open Monitoring"
  },
  {
    title: "About, Guide and API",
    href: hashFor({ page: "about" }),
    cta: "Open About"
  }
];

/** `setup`: this user can configure the Hub and no Connection Server account is saved yet. */
type Props = { onDone: () => void; setup?: boolean };

export function WelcomeTour({ onDone, setup = false }: Props) {
  const [steps] = useState(() => STEPS.filter((s) => setup || !s.setup));
  const [i, setI] = useState(0);
  const step = steps[i]!;
  const last = i >= steps.length - 1;

  return (
    <div className="welcome-tour" role="dialog" aria-modal="true" aria-labelledby="welcome-title">
      <div className="welcome-tour__box">
        <div className="welcome-tour__accent" aria-hidden="true" />
        <div className="welcome-tour__body">
          <p className="welcome-tour__kicker">{BRANDING.product}</p>
          <h2 id="welcome-title" className="welcome-tour__title">{step.title}</h2>
          <div className="welcome-tour__dots" aria-hidden="true">
            {steps.map((_, n) => (
              <span key={n} className={"welcome-tour__dot" + (n === i ? " is-on" : "")} />
            ))}
          </div>
          <div className="welcome-tour__actions">
            <button type="button" className="btn btn--ghost" onClick={onDone}>Skip</button>
            <span className="welcome-tour__spacer" />
            {i > 0 ? (
              <button type="button" className="btn btn--ghost" onClick={() => setI((n) => n - 1)}>Back</button>
            ) : null}
            {step.href && !last ? (
              <a className="btn btn--ghost" href={step.href} onClick={step.setup ? onDone : undefined}>{step.cta ?? "Open"}</a>
            ) : null}
            {last ? (
              <button type="button" className="btn btn--primary" onClick={onDone}>Get started</button>
            ) : (
              <button type="button" className="btn btn--primary" onClick={() => setI((n) => n + 1)}>Next</button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
