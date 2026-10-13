import { Link } from "react-router-dom";

export default function NotFound() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#0f1115] text-slate-200">
      <h1 className="text-4xl font-semibold text-white">404</h1>
      <p className="mt-2 text-sm text-slate-400">This page does not exist.</p>
      <Link
        to="/"
        className="mt-6 rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400"
      >
        Back to home
      </Link>
    </div>
  );
}
