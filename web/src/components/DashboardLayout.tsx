import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";

const navItems = [
  { to: "/app", label: "Overview", end: true },
  { to: "/app/upstreams", label: "Provider" },
  { to: "/app/teams", label: "Teams" },
  { to: "/app/keys", label: "Keys" },
  { to: "/app/budgets", label: "Budgets" },
  { to: "/app/usage", label: "Usage & QoS" },
  { to: "/app/sso", label: "SSO" },
];

const securityItems = [
  { to: "/app/security", label: "Overview", end: true },
  { to: "/app/security/policies", label: "Policies" },
  { to: "/app/security/audit", label: "Audit log" },
  { to: "/app/security/catalog", label: "Model catalog" },
];

const settingsItems = [
  { to: "/app/settings/invitations", label: "Invitations" },
];

export default function DashboardLayout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const onLogout = async () => {
    await logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="flex min-h-screen bg-[#0f1115] text-slate-200">
      <aside className="flex w-56 shrink-0 flex-col border-r border-white/10">
        <div className="border-b border-white/10 px-4 py-4">
          <NavLink
            to="/app"
            className="text-lg font-semibold tracking-tight text-white"
          >
            middLLMan
          </NavLink>
        </div>
        <nav className="flex flex-1 flex-col gap-1 px-2 py-4">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `rounded-md px-3 py-2 text-sm ${
                  isActive
                    ? "bg-white/10 text-white"
                    : "text-slate-400 hover:bg-white/5 hover:text-white"
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
          <div className="mt-4 mb-1 px-3 text-xs font-medium uppercase tracking-wider text-slate-500">
            Security
          </div>
          {securityItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `rounded-md px-3 py-2 text-sm ${
                  isActive
                    ? "bg-white/10 text-white"
                    : "text-slate-400 hover:bg-white/5 hover:text-white"
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
          <div className="mt-4 mb-1 px-3 text-xs font-medium uppercase tracking-wider text-slate-500">
            Settings
          </div>
          {settingsItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                `rounded-md px-3 py-2 text-sm ${
                  isActive
                    ? "bg-white/10 text-white"
                    : "text-slate-400 hover:bg-white/5 hover:text-white"
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-white/10 px-4 py-4">
          <span className="block truncate text-sm text-slate-400">{user}</span>
          <button
            onClick={onLogout}
            className="mt-2 w-full rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white"
          >
            Log out
          </button>
        </div>
      </aside>
      <main className="flex-1 overflow-y-auto">
        <div className="mx-auto max-w-5xl px-8 py-8">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
