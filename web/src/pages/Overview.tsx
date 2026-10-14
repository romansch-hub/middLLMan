import { Link } from "react-router-dom";
import { useAuth } from "../lib/auth";

export default function Overview() {
  const { user } = useAuth();
  return (
    <div>
      <h1 className="text-2xl font-semibold tracking-tight text-white">
        Overview
      </h1>
      <p className="mt-1 text-sm text-slate-400">Welcome, {user}.</p>
      <div className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6">
        <h2 className="text-sm font-medium text-white">Next steps</h2>
        <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-400">
          <li>
            Register an{" "}
            <Link
              to="/app/upstreams"
              className="text-indigo-400 hover:text-indigo-300"
            >
              upstream inference server
            </Link>{" "}
            (name, base URL, API key).
          </li>
          <li>
            Create a{" "}
            <Link
              to="/app/teams"
              className="text-indigo-400 hover:text-indigo-300"
            >
              team
            </Link>{" "}
            and invite users with a single-use link.
          </li>
          <li>Issue virtual keys and hand them out via the invite flow.</li>
        </ul>
      </div>
    </div>
  );
}
