import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { apiFetch } from "./api";

type AuthContextValue = {
  user: string | null;
  // RBAC role from /api/admin/me: "viewer" | "operator" | "admin" (v3 M1).
  role: string | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<boolean>;
  logout: () => Promise<void>;
};

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<string | null>(null);
  const [role, setRole] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch("/api/admin/me")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        setUser(d && typeof d.username === "string" ? d.username : null);
        setRole(d && typeof d.role === "string" ? d.role : null);
      })
      .catch(() => {
        setUser(null);
        setRole(null);
      })
      .finally(() => setLoading(false));
  }, []);

  const login = async (username: string, password: string) => {
    const r = await apiFetch("/api/admin/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    if (!r.ok) return false;
    const d = await r.json();
    setUser(typeof d.username === "string" ? d.username : username);
    setRole(typeof d.role === "string" ? d.role : null);
    return true;
  };

  const logout = async () => {
    await apiFetch("/api/admin/logout", { method: "POST" });
    setUser(null);
    setRole(null);
  };

  return (
    <AuthContext.Provider value={{ user, role, loading, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
