import { useEffect, useState, type FormEvent } from "react";
import EnterpriseGate from "../components/EnterpriseGate";
import { useLicense } from "../lib/license";
import {
  ALERT_EVENT_KINDS,
  createAlertChannel,
  deleteAlertChannel,
  listAlertChannels,
  testAlertChannel,
  updateAlertChannel,
  type AlertChannel,
  type AlertTestResult,
} from "../lib/enterprise";

const inputClass =
  "mt-1 w-full rounded-md border border-white/10 bg-[#0f1115] px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none";
const buttonClass =
  "rounded-md bg-indigo-500 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-400 disabled:opacity-60";
const ghostButtonClass =
  "rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 hover:bg-white/5 hover:text-white disabled:opacity-60";
const dangerButtonClass =
  "rounded-md border border-red-500/30 px-3 py-1.5 text-sm text-red-300 hover:bg-red-500/10 disabled:opacity-60";

function formatDate(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function AlertsContent() {
  const [channels, setChannels] = useState<AlertChannel[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<AlertChannel | null>(null);
  const [name, setName] = useState("");
  const [url, setURL] = useState("");
  const [events, setEvents] = useState<string[]>([...ALERT_EVENT_KINDS]);
  const [enabled, setEnabled] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const [testResults, setTestResults] = useState<Record<number, AlertTestResult>>({});
  const [testing, setTesting] = useState<number | null>(null);

  const load = async () => {
    setError(null);
    try {
      setChannels(await listAlertChannels());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load alert channels.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const resetForm = () => {
    setShowForm(false);
    setEditing(null);
    setName("");
    setURL("");
    setEvents([...ALERT_EVENT_KINDS]);
    setEnabled(true);
  };

  const startEdit = (c: AlertChannel) => {
    setEditing(c);
    setShowForm(true);
    setName(c.name);
    setURL("");
    setEvents(c.events.length > 0 ? c.events : [...ALERT_EVENT_KINDS]);
    setEnabled(c.enabled);
    setError(null);
  };

  const toggleEvent = (kind: string) => {
    setEvents((prev) =>
      prev.includes(kind) ? prev.filter((k) => k !== kind) : [...prev, kind],
    );
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (editing) {
        const patch: {
          name: string;
          url?: string;
          events: string[];
          enabled: boolean;
        } = { name, events, enabled };
        if (url !== "") patch.url = url;
        await updateAlertChannel(editing.id, patch);
      } else {
        await createAlertChannel({ name, url, events, enabled });
      }
      resetForm();
      await load();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to save alert channel.",
      );
    } finally {
      setSubmitting(false);
    }
  };

  const onToggleEnabled = async (c: AlertChannel) => {
    setError(null);
    try {
      await updateAlertChannel(c.id, { enabled: !c.enabled });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update channel.");
    }
  };

  const onTest = async (c: AlertChannel) => {
    setError(null);
    setTesting(c.id);
    try {
      const res = await testAlertChannel(c.id);
      setTestResults((prev) => ({ ...prev, [c.id]: res }));
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [c.id]: {
          delivered: false,
          error: err instanceof Error ? err.message : "test failed",
        },
      }));
    } finally {
      setTesting(null);
    }
  };

  const onDelete = async (c: AlertChannel) => {
    if (!window.confirm(`Delete alert channel "${c.name}"?`)) return;
    setError(null);
    try {
      await deleteAlertChannel(c.id);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete channel.");
    }
  };

  if (loading) {
    return <div className="text-sm text-slate-500">Loading…</div>;
  }

  return (
    <div>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Alert channels
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Webhook channels (Slack, SIEM, PagerDuty-style) that fire on
            guardrail verdicts and intent anomalies.
          </p>
        </div>
        {!showForm && (
          <button
            onClick={() => {
              resetForm();
              setShowForm(true);
              setError(null);
            }}
            className={buttonClass}
          >
            Add channel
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
          onSubmit={onSubmit}
          className="mt-6 rounded-xl border border-white/10 bg-white/[0.03] p-6"
        >
          <h2 className="text-sm font-medium text-white">
            {editing ? `Edit channel "${editing.name}"` : "New alert channel"}
          </h2>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <label className="block text-sm text-slate-400">
              Name
              <input
                type="text"
                required
                placeholder="Slack #sec-alerts"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className={inputClass}
              />
            </label>
            <label className="block text-sm text-slate-400">
              Webhook URL
              <input
                type="password"
                autoComplete="off"
                required={!editing}
                placeholder={
                  editing
                    ? "Leave blank to keep the current URL"
                    : "https://hooks.slack.com/services/…"
                }
                value={url}
                onChange={(e) => setURL(e.target.value)}
                className={inputClass}
              />
            </label>
          </div>
          <div className="mt-4">
            <div className="text-sm text-slate-400">Events</div>
            <div className="mt-2 flex flex-wrap gap-4">
              {ALERT_EVENT_KINDS.map((k) => (
                <label
                  key={k}
                  className="flex items-center gap-2 text-sm text-slate-300"
                >
                  <input
                    type="checkbox"
                    checked={events.includes(k)}
                    onChange={() => toggleEvent(k)}
                    className="rounded border-white/10 bg-[#0f1115]"
                  />
                  {k}
                </label>
              ))}
            </div>
          </div>
          <label className="mt-4 flex items-center gap-2 text-sm text-slate-400">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="rounded border-white/10 bg-[#0f1115]"
            />
            Enabled
          </label>
          <div className="mt-6 flex gap-3">
            <button type="submit" disabled={submitting} className={buttonClass}>
              {submitting
                ? "Saving…"
                : editing
                  ? "Save changes"
                  : "Create channel"}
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
              <th className="px-4 py-3 font-medium">Name</th>
              <th className="px-4 py-3 font-medium">Events</th>
              <th className="px-4 py-3 font-medium">Enabled</th>
              <th className="px-4 py-3 font-medium">Last fired</th>
              <th className="px-4 py-3 font-medium">Created</th>
              <th className="px-4 py-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {channels.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No alert channels yet.
                </td>
              </tr>
            ) : (
              channels.map((c) => {
                const test = testResults[c.id];
                return (
                  <tr key={c.id} className="border-b border-white/5 last:border-0">
                    <td className="px-4 py-3 text-white">
                      {c.name}
                      {test && (
                        <div className="mt-1 text-xs">
                          {test.delivered ? (
                            <span className="text-emerald-400">
                              Test delivered{test.status ? ` (HTTP ${test.status})` : ""}
                            </span>
                          ) : (
                            <span className="text-red-300">
                              Test failed{test.error ? `: ${test.error}` : ""}
                            </span>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {c.events.map((k) => (
                          <span
                            key={k}
                            className="rounded-full bg-white/5 px-2 py-0.5 text-xs text-slate-300"
                          >
                            {k}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <button
                        onClick={() => onToggleEnabled(c)}
                        className={`rounded-full px-2 py-0.5 text-xs ${
                          c.enabled
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-white/10 text-slate-400"
                        }`}
                      >
                        {c.enabled ? "On" : "Off"}
                      </button>
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {formatDate(c.last_fired_at)}
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {formatDate(c.created_at)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={() => onTest(c)}
                        disabled={testing === c.id}
                        className={ghostButtonClass + " mr-2"}
                      >
                        {testing === c.id ? "Testing…" : "Test"}
                      </button>
                      <button
                        onClick={() => startEdit(c)}
                        className={ghostButtonClass + " mr-2"}
                      >
                        Edit
                      </button>
                      <button
                        onClick={() => onDelete(c)}
                        className={dangerButtonClass}
                      >
                        Delete
                      </button>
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

export default function Alerts() {
  const { hasFeature } = useLicense();
  return (
    <EnterpriseGate feature="alerts" title="Alert channels">
      {hasFeature("alerts") ? <AlertsContent /> : null}
    </EnterpriseGate>
  );
}
