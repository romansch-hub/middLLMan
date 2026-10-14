import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";

const navItems = [
  { to: "/app", label: "Overview", end: true },
  { to: "/app/upstreams", label: "Upstreams" },
  { to: "/app/teams", label: "Teams" },
  { to: "/app/keys", label: "Keys" },
  { to: "/app/invitations", label: "Invitations" },
  { to: "/app/budgets", label: "Budgets" },
  { to: "/app/usage", label: "Usage & QoS" },
  { to: "/app/sso", label: "SSO" },
];

export default function DashboardLayout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const onLogout = async () => {
    await logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="min-h-screen bg-[#0f1115] text-slate-200">
      <header className="border-b border-white/10">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-4">
          <NavLink
            to="/app"
            className="text-lg font-semibold tracking-tight text-white"
          >
            middLLMan
          </NavLink>
          <nav className="flex items-center gap-1">
            {navItems.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  `rounded-md px-3 py-1.5 text-sm ${
                    isActive
                      ? "bg-white/10 text-white"
                      : "text-slate-400 hover:text-white"
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>
          <div className="flex items-center gap-3">
            <span className="text-sm text-slate-400">{user}</span>
            <button
              onClick={onLogout}
              className="rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white"
            >
              Log out
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-4 py-8">
        <Outlet />
      </main>
    </div>
  );
}
