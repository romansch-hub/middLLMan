import { useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { useUserAuth } from "../lib/userAuth";

export default function UserLogin() {
  const { user, loading, login } = useUserAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (!loading && user) return <Navigate to="/me" replace />;

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const ok = await login(email, password);
      if (ok) navigate("/me", { replace: true });
      else setError("Invalid email or password.");
    } catch {
      setError("Could not reach the server. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#0f1115] px-4 text-slate-200">
      <div className="w-full max-w-sm">
        <div className="mb-6 text-center">
          <Link
            to="/"
            className="text-lg font-semibold tracking-tight text-white"
          >
            middLLMan
          </Link>
          <h1 className="mt-4 text-xl font-medium text-white">Sign in</h1>
          <p className="mt-1 text-sm text-slate-400">
            Sign in to retrieve your virtual keys.
          </p>
        </div>
        <form
          onSubmit={onSubmit}
          className="rounded-xl border border-white/10 bg-white/[0.03] p-6"
        >
          {error && (
            <div className="mb-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-300">
              {error}
            </div>
          )}
          <label className="block text-sm text-slate-400">
            Email
            <input
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
            />
          </label>
          <label className="mt-4 block text-sm text-slate-400">
            Password
            <input
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
            />
          </label>
          <button
            type="submit"
            disabled={submitting}
            className="mt-6 w-full rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60"
          >
            {submitting ? "Signing in…" : "Sign in"}
          </button>
        </form>
        <p className="mt-4 text-center text-sm text-slate-500">
          <Link to="/invite" className="text-indigo-400 hover:text-indigo-300">
            Redeem an invitation
          </Link>
          {" · "}
          <Link to="/" className="hover:text-slate-300">
            Back to home
          </Link>
        </p>
      </div>
    </div>
  );
}
