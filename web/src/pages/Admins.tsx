import { useEffect, useState, type FormEvent } from "react";
import EnterpriseGate from "../components/EnterpriseGate";
import { useAuth } from "../lib/auth";
import {
  createAdmin,
  deleteAdmin,
  listAdmins,
  setAdminPassword,
  updateAdminRole,
  type AdminAccount,
} from "../lib/enterprise";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";
const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";
const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";
const dangerButtonClass =
  "rounded-md border border-red-500/30 px-3 py-1.5 text-sm text-red-300 hover:bg-red-500/10 disabled:opacity-60";

const ADMIN_ROLES = ["viewer", "operator", "admin"];

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString();
}

function roleBadge(role: string): string {
  if (role === "admin") return "bg-indigo-500/15 text-indigo-300";
  if (role === "operator") return "bg-emerald-500/15 text-emerald-300";
  return "bg-white/10 text-slate-300";
}

function AdminsContent() {
  const { user, role } = useAuth();
  const isAdmin = role === "admin";

  const [admins, setAdmins] = useState<AdminAccount[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showForm, setShowForm] = useState(false);
  const [newUsername, setNewUsername] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState("viewer");
  const [submitting, setSubmitting] = useState(false);

  // Per-row password reset: passwordFor holds the admin id being edited.
  const [passwordFor, setPasswordFor] = useState<number | null>(null);
  const [passwordValue, setPasswordValue] = useState("");
  const [savingPassword, setSavingPassword] = useState(false);

  const load = async () => {
    setError(null);
    try {
      setAdmins(await listAdmins());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load admins.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isAdmin) load();
    else setLoading(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin]);

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await createAdmin({
        username: newUsername,
        password: newPassword,
        role: newRole,
      });
      setNewUsername("");
      setNewPassword("");
      setNewRole("viewer");
      setShowForm(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create admin.");
    } finally {
      setSubmitting(false);
    }
  };

  const onRoleChange = async (a: AdminAccount, newRole: string) => {
    if (newRole === a.role) return;
    setError(null);
    try {
      await updateAdminRole(a.id, newRole);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update role.");
    }
  };

  const onSetPassword = async (id: number) => {
    if (passwordValue === "") return;
    setError(null);
    setSavingPassword(true);
    try {
      await setAdminPassword(id, passwordValue);
      setPasswordFor(null);
      setPasswordValue("");
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to set password.",
      );
    } finally {
      setSavingPassword(false);
    }
  };

  const onDelete = async (a: AdminAccount) => {
    if (
      !window.confirm(
        `Delete admin "${a.username}"? Their sessions are revoked.`,
      )
    ) {
      return;
    }
    setError(null);
    try {
      await deleteAdmin(a.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete admin.");
    }
  };

  if (!isAdmin) {
    return (
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Admins
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Role-based access control for the admin console.
        </p>
        <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
          <p className="text-sm text-slate-400">
            Only admin-role accounts can manage admins. You are signed in as{" "}
            <span className="text-white">{role ?? "unknown"}</span>.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Admins
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Role-based access control: viewers read, operators write, admins
            manage everything including other admins.
          </p>
        </div>
        {!showForm && (
          <button
            onClick={() => {
              setShowForm(true);
              setError(null);
            }}
            className={buttonClass}
          >
            Add admin
          </button>
        )}
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {showForm && (
        <form
          onSubmit={onCreate}
          className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6"
        >
          <h2 className="text-sm font-medium text-white">New admin account</h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-3">
            <label className="block text-sm text-slate-400">
              Username
              <input
                type="text"
                required
                autoComplete="off"
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Password
              <input
                type="password"
                required
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Role
              <select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value)}
                className={inputClass}
              >
                {ADMIN_ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting ? "Saving…" : "Create admin"}
            </button>
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className={ghostButtonClass}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="mt-6 overflow-x-auto rounded-xl border border-white/10">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-white/10 text-slate-400">
            <tr>
              <th className="px-4 py-3 font-medium">Username</th>
              <th className="px-4 py-3 font-medium">Role</th>
              <th className="px-4 py-3 font-medium">Created</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                  Loading…
                </td>
              </tr>
            ) : admins.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                  No admin accounts yet.
                </td>
              </tr>
            ) : (
              admins.map((a) => (
                <tr key={a.id} className="border-b border-white/5 last:border-0">
                  <td className="px-4 py-3 text-white">
                    {a.username}
                    {a.username === user && (
                      <span className="ml-1.5 text-xs text-slate-500">
                        (you)
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded-full px-2 py-0.5 text-xs capitalize ${roleBadge(a.role)}`}
                      >
                        {a.role}
                      </span>
                      <select
                        value={a.role}
                        disabled={a.username === user}
                        onChange={(e) => onRoleChange(a, e.target.value)}
                        className="rounded-md border border-white/10 bg-[#0f1115] px-2 py-1 text-xs text-slate-300 focus:border-indigo-500 focus:outline-none disabled:opacity-60"
                      >
                        {ADMIN_ROLES.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {formatDate(a.created_at)}
                  </td>
                  <td className="px-4 py-3 text-right">
                    {passwordFor === a.id ? (
                      <span className="inline-flex items-center gap-2">
                        <input
                          type="password"
                          autoComplete="new-password"
                          placeholder="New password"
                          value={passwordValue}
                          onChange={(e) => setPasswordValue(e.target.value)}
                          className="w-40 rounded-md border border-white/10 bg-[#0f1115] px-2 py-1 text-xs text-white focus:border-indigo-500 focus:outline-none"
                        />
                        <button
                          onClick={() => onSetPassword(a.id)}
                          disabled={savingPassword || passwordValue === ""}
                          className={buttonClass + " px-2 py-1 text-xs"}
                        >
                          Set
                        </button>
                        <button
                          onClick={() => {
                            setPasswordFor(null);
                            setPasswordValue("");
                          }}
                          className={ghostButtonClass + " px-2 py-1 text-xs"}
                        >
                          Cancel
                        </button>
                      </span>
                    ) : (
                      <>
                        <button
                          onClick={() => {
                            setPasswordFor(a.id);
                            setPasswordValue("");
                            setError(null);
                          }}
                          className={ghostButtonClass + " mr-2"}
                        >
                          Set password
                        </button>
                        <button
                          onClick={() => onDelete(a)}
                          disabled={a.username === user}
                          className={dangerButtonClass}
                        >
                          Delete
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// The admin endpoints require the admin role + the admin_roles feature;
// AdminsContent only fetches when the signed-in account is an admin.
export default function Admins() {
  return (
    <EnterpriseGate feature="admin_roles" title="Admins">
      <AdminsContent />
    </EnterpriseGate>
  );
}
