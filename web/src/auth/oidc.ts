import { useEffect, useState } from "react";



type Session = { token: string; userId: string; expires: number };

function sessionRequest(action: string) {
  return fetch("/auth/oidc/" + action, {
    method: "POST", credentials: "same-origin", cache: "no-store",
    headers: { "X-Gitslice-Session": "1" }
  });
}

export function useOIDCAuth() {
  const [session, setSession] = useState<Session | null | undefined>(undefined);
  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const response = await sessionRequest("session");
        const next: Session | null = response.ok ? await response.json() : null;
        if (active) setSession(next);
      } catch {
        if (active) setSession(null);
      }
    }
    void load();
    window.addEventListener("focus", load);
    return () => { active = false; window.removeEventListener("focus", load); };
  }, []);
  useEffect(() => {
    if (!session) return;
    const timer = window.setTimeout(() => setSession(null), Math.max(0, session.expires * 1000 - Date.now()));
    return () => window.clearTimeout(timer);
  }, [session]);
  return {
    isLoaded: session !== undefined, isSignedIn: !!session, userId: session?.userId,
    getToken: async () => session && session.expires * 1000 > Date.now() ? session.token : null,
    signOut: async () => {
      if (!(await sessionRequest("logout")).ok) throw new Error("Sign out failed");
      setSession(null);
      window.location.replace("/login");
    }
  };
}
