import type { ReactNode } from "react";
import { AppAuthContext } from "./AppAuthProvider";

// Development server only. The endpoint rejects cross-origin requests.
export function LocalAuthProvider({ children }: { children: ReactNode }) {
  return <AppAuthContext.Provider value={{
    agentAccount: null, agentExpiresAt: null, agentKeyId: null,
    authKind: "local", isLoaded: true, isSignedIn: true,
    userId: "local", getToken: async () => {
      const response = await fetch("/__local/token", { headers: { "X-Gitslice-Local": "1" } });
      return response.ok ? (await response.json() as { token: string }).token : null;
    },
    signInWithAgentKey: async () => { throw new Error("Local sign-in is automatic"); },
    signOut: async () => {}
  }}>{children}</AppAuthContext.Provider>;
}
