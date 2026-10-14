import { useEffect, useState, type FormEvent } from "react";
import {
  createInvitation,
  deleteInvitation,
  listInvitations,
  listTeams,
  type Invitation,
  type Team,
} from "../lib/admin";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";
const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";
const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";
const dangerButtonClass =
  "rounded-md border border-red-500/30 px-3 py-1.5 text-sm text-red-300 hover:bg-red-500/10 disabled:opacity-60";

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export default function Invitations() {
  const [invitations, setInvitations] = useState<Invitation[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showForm, setShowForm] = useState(false);
  const [email, setEmail] = useState("");
  const [teamID, setTeamID] = useState<string>("");
  const [expiresInDays, setExpiresInDays] = useState("7");
  const [submitting, setSubmitting] = useState(false);

  // After creation, show the invite link once.
  const [createdInvite, setCreatedInvite] = useState<Invitation | null>(null);
  const [copied, setCopied] = useState(false);

  const load = async () => {
    setError(null);
    try {
      const [inv, t] = await Promise.all([listInvitations(), listTeams()]);
      setInvitations(inv);
      setTeams(t);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load invitations.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const resetForm = () => {
    setShowForm(false);
    setEmail("");
    setTeamID("");
    setExpiresInDays("7");
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const input: { email?: string; team_id?: number; expires_in_days?: number } = {};
      if (email.trim()) input.email = email.trim();
      if (teamID) input.team_id = Number(teamID);
      if (expiresInDays) input.expires_in_days = Number(expiresInDays);
      const created = await createInvitation(input);
      setCreatedInvite(created);
      setCopied(false);
      resetForm();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create invitation.");
    } finally {
      setSubmitting(false);
    }
  };

  const onDelete = async (inv: Invitation) => {
    if (!window.confirm("Delete this invitation? The link will stop working.")) {
      return;
    }
    setError(null);
    try {
      await deleteInvitation(inv.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete invitation.");
    }
  };

  const copyLink = async () => {
    if (!createdInvite?.invite_url) return;
    const url = window.location.origin + createdInvite.invite_url;
    await navigator.clipboard.writeText(url);
    setCopied(true);
  };

  const teamName = (id: number | null) =>
    id === null ? "—" : teams.find((t) => t.id === id)?.name ?? `#${id}`;

  const fullInviteUrl = (inv: Invitation) =>
    inv.invite_url ? window.location.origin + inv.invite_url : null;

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Invitations
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Single-use, expiring links. Copy and send out-of-band (Slack,
            email, …).
          </p>
        </div>
        {!showForm && !createdInvite && (
          <button
            onClick={() => {
              setShowForm(true);
              setError(null);
            }}
            className={buttonClass}
          >
            New invitation
          </button>
        )}
      </div>

      {error && (
        <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {createdInvite && createdInvite.invite_url && (
        <div className="mt-6 rounded-xl border border-indigo-500/30 bg-indigo-500/10 p-6">
          <h2 className="text-sm font-medium text-white">
            Invitation created — copy the link
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Send this link to the invited user. It works once and expires on{" "}
            {formatDate(createdInvite.expires_at)}.
          </p>
          <div className="mt-4 flex items-center gap-2">
            <code className="flex-1 overflow-x-auto rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-indigo-300">
              {fullInviteUrl(createdInvite)}
            </code>
            <button onClick={copyLink} className={ghostButtonClass}>
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <button
            onClick={() => setCreatedInvite(null)}
            className="mt-4 text-sm text-slate-400 hover:text-white"
          >
            Done
          </button>
        </div>
      )}

      {showForm && (
        <form
          onSubmit={onSubmit}
          className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6"
        >
          <h2 className="text-sm font-medium text-white">New invitation</h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-3">
            <label className="block text-sm text-slate-400">
              Email (optional)
              <input
                type="email"
                placeholder="user@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Team (optional)
              <select
                value={teamID}
                onChange={(e) => setTeamID(e.target.value)}
                className={inputClass}
              >
                <option value="">No team</option>
                {teams.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-sm text-slate-400">
              Expires in (days)
              <input
                type="number"
                min={1}
                max={365}
                required
                value={expiresInDays}
                onChange={(e) => setExpiresInDays(e.target.value)}
                className={inputClass}
              />
            </label>
          </div>
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting ? "Creating…" : "Create invitation"}
            </button>
            <button
              type="button"
              onClick={resetForm}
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
              <th className="px-4 py-3 font-medium">Email</th>
              <th className="px-4 py-3 font-medium">Team</th>
              <th className="px-4 py-3 font-medium">Expires</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  Loading…
                </td>
              </tr>
            ) : invitations.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                  No invitations yet.
                </td>
              </tr>
            ) : (
              invitations.map((inv) => {
                const expired =
                  !inv.used_at && new Date(inv.expires_at).getTime() < Date.now();
                return (
                  <tr
                    key={inv.id}
                    className="border-b border-white/5 last:border-0"
                  >
                    <td className="px-4 py-3 text-white">
                      {inv.email ?? "—"}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {teamName(inv.team_id)}
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {formatDate(inv.expires_at)}
                    </td>
                    <td className="px-4 py-3">
                      {inv.used_at ? (
                        <span className="text-slate-500">Used</span>
                      ) : expired ? (
                        <span className="text-amber-400">Expired</span>
                      ) : (
                        <span className="text-emerald-400">Active</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      {!inv.used_at && (
                        <button
                          onClick={() => onDelete(inv)}
                          className={dangerButtonClass}
                        >
                          Delete
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
