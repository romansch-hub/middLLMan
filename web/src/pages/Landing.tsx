import { Link } from "react-router-dom";

const features = [
  {
    title: "Virtual keys",
    text: "Issue mllm_… keys to teams or individuals. Real upstream API keys stay on the server, encrypted at rest.",
  },
  {
    title: "Teams & invitations",
    text: "Group users into teams, share keys, and onboard with single-use invite links.",
  },
  {
    title: "QoS fair-share",
    text: "Token budgets with SLURM-style priority queues — over-budget users are deprioritized, never locked out.",
  },
];

export default function Landing() {
  return (
    <div className="min-h-screen bg-[#0f1115] text-slate-200">
      <header className="mx-auto flex h-16 max-w-5xl items-center justify-between px-4">
        <span className="text-lg font-semibold tracking-tight text-white">
          middLLMan
        </span>
        <div className="flex items-center gap-4">
          <a href="/login/sso" className="text-sm text-slate-400 hover:text-white">
            SSO
          </a>
          <Link to="/user-login" className="text-sm text-slate-400 hover:text-white">
            Sign in
          </Link>
          <Link to="/login" className="text-sm text-slate-400 hover:text-white">
            Admin login
          </Link>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-4">
        <section className="flex flex-col items-center py-24 text-center">
          <h1 className="text-5xl font-semibold tracking-tight text-white">
            middLLMan
          </h1>
          <p className="mt-4 max-w-xl text-lg text-slate-400">
            The self-hosted middleman between your AI inference servers and
            your users.
          </p>
          <p className="mt-2 max-w-xl text-sm text-slate-500">
            Register upstream servers, issue virtual keys to teams, invite
            users by link — and let them call any OpenAI-compatible endpoint
            without ever seeing the real API key.
          </p>
          <div className="mt-8 flex gap-3">
            <Link
              to="/login"
              className="rounded-md bg-indigo-500 px-5 py-2.5 text-sm font-medium text-white hover:bg-indigo-400"
            >
              Admin login
            </Link>
            <Link
              to="/invite"
              className="rounded-md border border-white/10 px-5 py-2.5 text-sm font-medium text-slate-300 hover:bg-white/5 hover:text-white"
            >
              Redeem an invitation
            </Link>
          </div>
        </section>
        <section className="grid gap-4 pb-24 sm:grid-cols-3">
          {features.map((f) => (
            <div
              key={f.title}
              className="rounded-xl border border-white/10 bg-white/[0.03] p-5"
            >
              <h2 className="text-sm font-medium text-white">{f.title}</h2>
              <p className="mt-2 text-sm text-slate-400">{f.text}</p>
            </div>
          ))}
        </section>
      </main>
      <footer className="border-t border-white/10">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-4 text-sm text-slate-500">
          <span>Apache-2.0</span>
          <a
            href="https://github.com/romansch-hub/middLLMan"
            className="hover:text-slate-300"
          >
            GitHub
          </a>
        </div>
      </footer>
    </div>
  );
}
