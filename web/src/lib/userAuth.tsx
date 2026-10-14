import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { apiFetch } from "./api";
import type { UserInfo } from "./user";

type UserAuthContextValue = {
  user: UserInfo | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<boolean>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
};

const UserAuthContext = createContext<UserAuthContextValue | null>(null);

export function UserAuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = async () => {
    try {
      const r = await apiFetch("/api/users/me");
      if (r.ok) {
        setUser(await r.json());
      } else {
        setUser(null);
      }
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refresh();
  }, []);

  const login = async (email: string, password: string) => {
    const r = await apiFetch("/api/users/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    if (!r.ok) return false;
    await refresh();
    return true;
  };

  const logout = async () => {
    await apiFetch("/api/users/logout", { method: "POST" });
    setUser(null);
  };

  return (
    <UserAuthContext.Provider value={{ user, loading, login, logout, refresh }}>
      {children}
    </UserAuthContext.Provider>
  );
}

export function useUserAuth(): UserAuthContextValue {
  const ctx = useContext(UserAuthContext);
  if (!ctx) throw new Error("useUserAuth must be used within UserAuthProvider");
  return ctx;
}
