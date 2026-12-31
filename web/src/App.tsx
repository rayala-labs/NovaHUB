import { useCallback, useEffect, useState } from "react";
import { AppShell } from "./components/AppShell";
import { AppSignInPage } from "./pages/AppSignInPage";
import { StandbyBanner, StandbyPage } from "./pages/HaCard";
import { fetchClientConfig, fetchMe, type RuntimeCapabilities } from "./api/client";
import { appAuth } from "./api/appAuth";
import type { AppAuthStatus } from "./api/appAuth";
import { AppUserContext } from "./appAuthContext";
import { RuntimeProvider } from "./runtimeContext";
import type { AuthSession } from "./types";

/** One sign-in: the Nova Hub account (local account or directory group member) gates the app and sets permissions. Horizon is read
 * server-side by the service account. */
export default function App() {
  const [status, setStatus] = useState<AppAuthStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [session, setSession] = useState<AuthSession | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);
  const [runtime, setRuntime] = useState<RuntimeCapabilities | undefined>();

  const [haRole, setHaRole] = useState("");
  const standby = haRole === "standby" || haRole === "decommissioned";

  const refresh = useCallback(async () => {
    try {
      const role = fetch("/api/ha/role", { credentials: "same-origin" }).then((r) => r.json() as Promise<{ role?: string }>).then((j) => j.role ?? "", () => "");
      const config = fetchClientConfig().then((c) => c.runtime, () => undefined);
      const s = await appAuth.status();
      setStatus(s);
      setStatusError(null);
      setHaRole(await role);
      setRuntime(await config);
      if (s.signedIn && s.user && !s.user.mustChangePassword) {
        try {
          setSession(await fetchMe());
        } catch {
          setSession(null);
        }
      } else {
        setSession(null);
      }
    } catch (e) {
      setStatusError(e instanceof Error ? e.message : "Can't reach the Nova Hub service.");
    } finally {
      setBootstrapping(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const onChanged = () => void refresh();
    window.addEventListener("hhd:app-auth-changed", onChanged);
    return () => window.removeEventListener("hhd:app-auth-changed", onChanged);
  }, [refresh]);

  const appSignOut = useCallback(async () => {
    await appAuth.logout();
    setSession(null);
    await refresh();
  }, [refresh]);

  if (bootstrapping) {
    return (
      <div className="app-boot" role="status" aria-live="polite">
        <span className="signin__spinner signin__spinner--dark" aria-hidden="true" />
        <span>Checking session…</span>
      </div>
    );
  }

  if (!status) {
    return (
      <div className="app-boot" role="alert">
        <span>{statusError ?? "Can't reach the Nova Hub service."}</span>
      </div>
    );
  }

  const banner = standby ? <StandbyBanner role={haRole} /> : null;

  if (status.setupRequired) {
    return <>{banner}<AppSignInPage status={status} mode="setup" onDone={() => void refresh()} /></>;
  }

  if (!status.signedIn || !status.user) {
    return <>{banner}<AppSignInPage status={status} mode="signin" onDone={() => void refresh()} /></>;
  }

  if (status.user.mustChangePassword) {
    return <>{banner}<AppSignInPage status={status} mode="change" onDone={() => void refresh()} onSignOut={() => void appSignOut()} /></>;
  }

  const appUser = status.user;

  if (standby) {
    return (
      <RuntimeProvider runtime={runtime}>
        <AppUserContext.Provider value={appUser}>
          <StandbyPage name={appUser.displayName || appUser.username} onSignOut={() => void appSignOut()} />
        </AppUserContext.Provider>
      </RuntimeProvider>
    );
  }

  const live: AuthSession = session ?? { displayName: appUser.displayName || appUser.username, server: "" };

  return (
    <RuntimeProvider runtime={runtime}>
      <AppUserContext.Provider value={appUser}>
        <AppShell
          session={live}
          appUser={appUser}
          onSignOut={() => void appSignOut()}
        />
      </AppUserContext.Provider>
    </RuntimeProvider>
  );
}
