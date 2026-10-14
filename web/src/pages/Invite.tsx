import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { getInvitationInfo, redeemInvitation, type InvitationInfo } from "../lib/user";
import { useUserAuth } from "../lib/userAuth";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";

export default function Invite() {
  const { token } = useParams<{ token: string }>();
  const navigate = useNavigate();
  const { user, loading: authLoading, refresh } = useUserAuth();

  const [manualToken, setManualToken] = useState("");
  const [info, setInfo] = useState<InvitationInfo | null>(null);
  const [infoLoading, setInfoLoading] = useState(false);
  const [infoError, setInfoError] = useState<string | null>(null);

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // If already logged in as a user, go to /me.
  useEffect(() => {
    if (!authLoading && user) {
      navigate("/me", { replace: true });
    }
  }, [authLoading, user, navigate]);

  // Load invitation info when a token is present.
  useEffect(() => {
    if (!token) return;
    setInfoLoading(true);
    setInfoError(null);
    getInvitationInfo(token)
      .then((d) => {
        setInfo(d);
        if (d.email) setEmail(d.email);
      })
      .catch((e) =>
        setInfoError(e instanceof Error ? e.message : "Invalid invitation."),
      )
      .finally(() => setInfoLoading(false));
  }, [token]);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setError(null);
    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    setSubmitting(true);
    try {
      await redeemInvitation(token, email, password);
      await refresh();
      navigate("/me", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to redeem invitation.");
    } finally {
      setSubmitting(false);
    }
  };

  // No token: show a form to paste one.
  if (!token) {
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
            <h1 className="mt-4 text-xl font-medium text-white">
              Redeem an invitation
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Paste the invitation token from your invite link.
            </p>
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (manualToken.trim()) {
                navigate(`/invite/${manualToken.trim()}`);
              }
            }}
            className="rounded-xl border border-white/10 bg-white/[0.03] p-6"
          >
            <label className="block text-sm text-slate-400">
              Invitation token
              <input
                type="text"
                required
                placeholder="Paste the token from your invite link"
                value={manualToken}
                onChange={(e) => setManualToken(e.target.value)}
                className={inputClass}
              />
            </label>
            <button
              type="submit"
              className="mt-6 w-full rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60"
            >
              Continue
            </button>
          </form>
          <p className="mt-4 text-center text-sm text-slate-500">
            <Link to="/" className="hover:text-slate-300">
              Back to home
            </Link>
          </p>
        </div>
      </div>
    );
  }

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
          <h1 className="mt-4 text-xl font-medium text-white">
            Redeem your invitation
          </h1>
          {infoLoading ? (
            <p className="mt-1 text-sm text-slate-400">Validating invitation…</p>
          ) : infoError ? (
            <p className="mt-1 text-sm text-red-400">{infoError}</p>
          ) : info ? (
            <p className="mt-1 text-sm text-slate-400">
              Set a password to create your account
              {info.team_name ? (
                <>
                  {" "}and join <span className="text-white">{info.team_name}</span>
                </>
              ) : null}
              .
            </p>
          ) : null}
        </div>

        {infoError ? (
          <div className="rounded-xl border border-white/10 bg-white/[0.03] p-6 text-center">
            <p className="text-sm text-slate-400">
              This invitation link is invalid, expired, or already used.
            </p>
            <Link
              to="/"
              className="mt-4 inline-block text-sm text-indigo-400 hover:text-indigo-300"
            >
              Back to home
            </Link>
          </div>
        ) : (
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
                readOnly={info?.email != null}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className={inputClass + (info?.email ? " opacity-60" : "")}
              />
            </label>
            <label className="mt-4 block text-sm text-slate-400">
              Password
              <input
                type="password"
                autoComplete="new-password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="mt-4 block text-sm text-slate-400">
              Confirm password
              <input
                type="password"
                autoComplete="new-password"
                required
                minLength={8}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className={inputClass}
              />
            </label>
            <button
              type="submit"
              disabled={submitting || infoLoading || !info}
              className="mt-6 w-full rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60"
            >
              {submitting ? "Creating account…" : "Set password & continue"}
            </button>
          </form>
        )}
        <p className="mt-4 text-center text-sm text-slate-500">
          <Link to="/" className="hover:text-slate-300">
            Back to home
          </Link>
        </p>
      </div>
    </div>
  );
}
