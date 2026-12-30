import { createContext, useCallback, useContext } from "react";
import type { AppUserInfo } from "./api/appAuth";

/** Signed-in app user. UI hides actions the user lacks; the server enforces every one regardless. */
export const AppUserContext = createContext<AppUserInfo | null>(null);

export function useAppUser(): AppUserInfo | null {
  return useContext(AppUserContext);
}

export function useCan(): (permission: string) => boolean {
  const user = useContext(AppUserContext);
  return useCallback((permission: string) => !!user && !user.mustChangePassword && user.permissions.includes(permission), [user]);
}
