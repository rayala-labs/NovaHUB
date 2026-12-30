import { useEffect, useRef, useState } from "react";

/** Every confirmation and prompt is an in-app dialog in the Hub theme (light / dark), never the browser's confirm / alert / prompt.
 *  `await confirmDialog("Delete X?")` or `await confirmDialog({ title, rows, ok, danger })`; `await promptDialog(message, value)`. */
export type Ask = { title: string; message?: string; rows?: [string, string][]; ok?: string; danger?: boolean };
type Pending = Ask & { input?: { value: string }; done: (v: boolean | string | null) => void };

const DANGER = /^(delete|remove|replace|reset|discard|stop)\b/i;
const VERBS = /^(delete|remove|replace|reset|discard|stop|enable|use|post|publish|accept|turn on)\b/i;
let show: ((p: Pending) => void) | null = null;

function ask(a: Ask, input?: { value: string }) {
  return new Promise<boolean | string | null>((done) => (show ? show({ ...a, input, done }) : done(input ? null : false)));
}

export function confirmDialog(a: string | Ask): Promise<boolean> {
  const x = typeof a === "string" ? { title: a } : a;
  const verb = VERBS.exec(x.title)?.[1];
  return ask({ ok: verb ? verb[0].toUpperCase() + verb.slice(1).toLowerCase() : "OK", danger: DANGER.test(x.title), ...x }).then((v) => v === true);
}

export function promptDialog(message: string, value = ""): Promise<string | null> {
  const [title, ...rest] = message.split("\n\n");
  return ask({ title, message: rest.join("\n\n") || undefined, ok: "OK" }, { value }).then((v) => (typeof v === "string" ? v : null));
}

export function ConfirmHost() {
  const [p, setP] = useState<Pending | null>(null);
  const [text, setText] = useState("");
  const okRef = useRef<HTMLButtonElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const inRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    show = (n) => { setText(n.input?.value ?? ""); setP(n); };
    return () => { show = null; };
  }, []);
  useEffect(() => {
    if (!p) return;
    (p.input ? inRef : p.danger ? cancelRef : okRef).current?.focus();
  }, [p]);
  if (!p) return null;
  const close = (v: boolean | string | null) => { setP(null); p.done(v); };
  const yes = () => close(p.input ? text : true);
  const no = () => close(p.input ? null : false);
  return (
    <div className="hub-dlg__scrim" onMouseDown={no}>
      <div className="hub-dlg" role="alertdialog" aria-modal="true" aria-labelledby="hub-dlg-title" onMouseDown={(e) => e.stopPropagation()}
        onKeyDown={(e) => { if (e.key === "Escape") { e.preventDefault(); no(); } }}>
        <h3 id="hub-dlg-title" className="hub-dlg__title">{p.title}</h3>
        {p.message ? <p className="hub-dlg__msg">{p.message}</p> : null}
        {p.rows?.length ? (
          <dl className="hub-dlg__rows">
            {p.rows.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
          </dl>
        ) : null}
        {p.input ? (
          <input ref={inRef} className="hub-dlg__input" value={text} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") yes(); }} />
        ) : null}
        <div className="hub-dlg__foot">
          <button ref={cancelRef} type="button" className="btn btn--ghost btn--sm" onClick={no}>Cancel</button>
          <button ref={okRef} type="button" className={"btn btn--sm " + (p.danger ? "btn--danger" : "btn--primary")} onClick={yes}>{p.ok ?? "OK"}</button>
        </div>
      </div>
    </div>
  );
}
