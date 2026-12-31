import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { appAuth } from "../api/appAuth";
import type { AppAuthStatus } from "../api/appAuth";
import { BRANDING } from "../branding";
import { AlertIcon, BrandMark, SignInBrand } from "./SignInPage";

/** "Remember my user name" keeps only the user name in this browser (never the password or session token). */
const REMEMBER_KEY = "hh.signin.username";
const readRemembered = () => { try { return window.localStorage.getItem(REMEMBER_KEY) ?? ""; } catch { return ""; } };
const writeRemembered = (v: string | null) => { try { if (v) window.localStorage.setItem(REMEMBER_KEY, v); else window.localStorage.removeItem(REMEMBER_KEY); } catch { /* storage blocked */ } };

type Mode = "setup" | "signin" | "change";

type Props = {
  status: AppAuthStatus;
  mode: Mode;
  onDone: () => void;
  onSignOut?: () => void;
};

/** Nova Hub sign-in (local account or DOMAIN\name). It gates the app and sets permissions; Horizon is read server-side with the
 * service account. */
export function AppSignInPage({ status, mode, onDone, onSignOut }: Props) {
  const [username, setUsername] = useState(() => readRemembered());
  const [remember, setRemember] = useState(() => !!readRemembered());
  const [password, setPassword] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(() => {
    try { return new URLSearchParams(location.search).get("oidcError"); } catch { return null; }
  });
  const [busy, setBusy] = useState(false);
  const min = status.minPasswordLength;
  useEffect(() => {
    if (!location.search) return;
    history.replaceState(null, "", location.pathname + location.hash);
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if ((mode === "setup" || mode === "change") && next !== confirm) {
      setError("The two passwords don't match.");
      return;
    }
    setBusy(true);
    try {
      if (mode === "setup") await appAuth.setup(next, confirm);
      else if (mode === "change") await appAuth.changePassword(password, next);
      else {
        await appAuth.login(username.trim(), password);
        writeRemembered(remember ? username.trim() : null);
      }
      setPassword("");
      setNext("");
      setConfirm("");
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  const title = mode === "setup" ? "Finish setup" : mode === "change" ? "Change your password" : BRANDING.signInHeading;
  const subtitle =
    mode === "setup"
      ? "Set the built-in admin password."
      : mode === "change"
        ? "Temporary password. Set a new one to continue."
        : "";

  const errorBox = (
    <div aria-live="assertive">
      {error ? (
        <div className="signin__error" id="appsignin-error" role="alert">
          <AlertIcon />
          <span>{error}</span>
        </div>
      ) : null}
    </div>
  );

  return (
    <div className="signin">
      <SignInBrand />
      <main className="signin__main">
        <div className="signin__card signin__card--brand">
          <header className="signin__card-head">
            <div className="signin__card-eyebrow">{BRANDING.product}</div>
            <h2 className="signin__title">{title}</h2>
            {subtitle ? <p className="signin__subtitle">{subtitle}</p> : null}
          </header>
          {mode === "setup" && !status.setupAllowedHere ? (
            <div className="signin__error" role="alert">
              <AlertIcon />
              <span>Setup is only available on the server.</span>
            </div>
          ) : (
            <form className="signin__form" onSubmit={onSubmit} aria-busy={busy}>
              <fieldset className="signin__fieldset">
                <legend className="sr-only">{title}</legend>
                {mode === "setup" ? (
                  <div className="signin__field">
                    <label htmlFor="app-admin">User name</label>
                    <input id="app-admin" value="admin" readOnly autoComplete="username" />
                  </div>
                ) : null}
                {mode === "signin" ? (
                  <div className="signin__field">
                    <label htmlFor="app-username">User name</label>
                    <input
                      id="app-username"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      required
                      autoComplete="username"
                      spellCheck={false}
                      placeholder="username"
                      aria-describedby={error ? "appsignin-error" : undefined}
                    />
                  </div>
                ) : null}
                {mode !== "setup" ? (
                  <div className="signin__field">
                    <label htmlFor="app-password">{mode === "change" ? "Current password" : "Password"}</label>
                    <input
                      id="app-password"
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                      autoComplete="current-password"
                    />
                  </div>
                ) : null}
                {mode !== "signin" ? (
                  <>
                    <div className="signin__field">
                      <label htmlFor="app-new">New password</label>
                      <input
                        id="app-new"
                        type="password"
                        value={next}
                        onChange={(e) => setNext(e.target.value)}
                        required
                        minLength={min}
                        autoComplete="new-password"
                      />
                    </div>
                    <div className="signin__field">
                      <label htmlFor="app-confirm">Confirm new password</label>
                      <input
                        id="app-confirm"
                        type="password"
                        value={confirm}
                        onChange={(e) => setConfirm(e.target.value)}
                        required
                        minLength={min}
                        autoComplete="new-password"
                      />
                    </div>
                    <p className="signin__hint">At least {min} characters, and not containing the user name.</p>
                  </>
                ) : null}
                {mode === "signin" ? (
                  <label className="signin__remember">
                    <input
                      type="checkbox"
                      checked={remember}
                      onChange={(e) => {
                        setRemember(e.target.checked);
                        if (!e.target.checked) writeRemembered(null);
                      }}
                    />
                    <span>Remember my user name</span>
                  </label>
                ) : null}
                {errorBox}
                <button className="signin__submit" type="submit" disabled={busy}>
                  {busy ? <span className="signin__spinner" aria-hidden="true" /> : null}
                  <span>
                    {busy ? "Working…" : mode === "setup" ? "Set admin password" : mode === "change" ? "Change password" : "Sign in"}
                  </span>
                </button>
                {mode === "signin" && status.oidc?.enabled && status.oidc.loginUrl ? (
                  <>
                    <div className="signin__or"><span>or</span></div>
                    <a className="signin__submit signin__submit--microsoft" href={status.oidc.loginUrl}>
                      <span className="signin__ms" aria-hidden="true"><i /><i /><i /><i /></span>
                      <span>Sign in with Microsoft</span>
                    </a>
                  </>
                ) : null}
                {mode === "signin" ? (
                  <div className="signin__notes">
                    <p className="signin__hint">
                      Accounts lock for {status.lockout.lockoutMinutes} minutes after {status.lockout.maxFailedAttempts} failed sign-in attempts.
                    </p>
                  </div>
                ) : null}
              </fieldset>
            </form>
          )}
        </div>
        <footer className="signin__footer">
          <span className="signin__foot-brand">
            <BrandMark />
            <span><b>{BRANDING.product}</b></span>
          </span>
          {status.user && onSignOut ? (
            <span className="signin__appuser">
              {status.user.username}
              {" · "}
              <button type="button" className="signin__link" onClick={onSignOut}>
                Sign out
              </button>
            </span>
          ) : null}
        </footer>
      </main>
    </div>
  );
}
