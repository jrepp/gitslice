import type { AuthKind } from "./AppAuthProvider";

export const oidcEnabled = import.meta.env.VITE_AUTH_PROVIDER === "oidc";

export function isHumanAuth(kind: AuthKind) {
  return kind === "clerk" || kind === "oidc";
}
