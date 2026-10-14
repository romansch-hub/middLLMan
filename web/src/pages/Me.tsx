import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { getMyKeys, type UserKey } from "../lib/user";
import { useUserAuth } from "../lib/userAuth";

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString();
}

export default function Me() {
  const { user, loading: authLoading, logout } = useUserAuth();
  const navigate = useNavigate();
  const [keys, setKeys] = useState<UserKey[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedID, setCopiedID] = useState<number | null>(null);

  useEffect(() => {
    if (!authLoading && !user) {
      navigate("/user-login", { replace: true });
    }
  }, [authLoading, user, navigate]);

  useEffect(() => {
    if (!user) return;
    getMyKeys()
      .then(setKeys)
      .catch((e) =>
        setError(e instanceof Error ? e.message : "Failed to load keys."),
      )
      .finally(() => setLoading(false));
  }, [user]);

  const copyKey = async (k: UserKey) => {
    await navigator.clipboard.writeText(k.key);
    setCopiedID(k.id);
    setTimeout(() => setCopiedID(null), 2000);
  };

  const onLogout = async () => {
    await logout();
    navigate("/", { replace: true });
  };

  if (authLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0f1115] text-slate-400">
        Loading…
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#0f1115] text-slate-200">
      <header className="border-b border-white/10">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-4">
          <Link
            to="/"
            className="text-lg font-semibold tracking-tight text-white"
          >
            middLLMan
          </Link>
          <div className="flex items-center gap-3">
            {user && <span className="text-sm text-slate-400">{user.email}</span>}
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
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Your keys
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Use these virtual keys to call the inference API. The real upstream
            API key never leaves the server.
            {user?.team_name ? (
              <>
                {" "}You are a member of{" "}
                <span className="text-white">{user.team_name}</span>.
              </>
            ) : null}
          </p>
        </div>

        {error && (
          <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
            {error}
          </div>
        )}

        <div className="mt-2 rounded-xl border border-white/10 bg-white/[0.03] p-4">
          <h2 className="text-sm font-medium text-white">Example request</h2>
          <pre className="mt-2 overflow-x-auto text-xs text-slate-400">
            {`curl http://YOUR_HOST:8080/v1/chat/completions \\
  -H "Authorization: Bearer mllm_YOUR_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"model": "your-model", "messages": [{"role": "user", "content": "Hello"}]}'`}
          </pre>
        </div>

        <div className="mt-6">
          {loading ? (
            <p className="text-sm text-slate-500">Loading keys…</p>
          ) : keys.length === 0 ? (
            <div className="rounded-xl border border-white/10 p-6 text-center">
              <p className="text-sm text-slate-500">
                You don't have any keys yet. Ask your administrator for an
                invitation.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              {keys.map((k) => (
                <div
                  key={k.id}
                  className="rounded-xl border border-white/10 bg-white/[0.03] p-5"
                >
                  <div className="flex items-center justify-between">
                    <div>
                      <h2 className="text-sm font-medium text-white">
                        {k.label}
                      </h2>
                      <p className="mt-1 text-xs text-slate-500">
                        {k.upstream_name} ·{" "}
                        {k.scope === "team" ? "Team-shared" : "Personal"} ·{" "}
                        {formatDate(k.created_at)}
                      </p>
                    </div>
                    <span
                      className={`rounded-full px-2 py-0.5 text-xs ${
                        k.scope === "team"
                          ? "bg-indigo-500/10 text-indigo-300"
                          : "bg-emerald-500/10 text-emerald-300"
                      }`}
                    >
                      {k.scope === "team" ? "Team" : "Personal"}
                    </span>
                  </div>
                  <div className="mt-3 flex items-center gap-2">
                    <code className="flex-1 overflow-x-auto rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-indigo-300">
                      {k.key}
                    </code>
                    <button
                      onClick={() => copyKey(k)}
                      className="rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white"
                    >
                      {copiedID === k.id ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <p className="mt-2 text-xs text-slate-500">
                    Upstream: {k.upstream_base_url}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
