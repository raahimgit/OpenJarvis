import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { createWindowActivationTask, listDesktopTasks, type JarvisDesktopTask } from '../../lib/jarvis-tasks';
import { isTauri } from '../../lib/api';

const stateLabels: Record<string, string> = {
  proposed: 'Pending native review', authorized: 'Authorized', executing: 'Running',
  observing: 'Verifying', verified: 'Verified', failed: 'Failed', denied: 'Denied',
  cancelled: 'Cancelled', unverified: 'Verification incomplete',
  reconciliation_required: 'Reconciliation required',
};

export function JarvisTaskPanel() {
  const [title, setTitle] = useState('');
  const [tasks, setTasks] = useState<JarvisDesktopTask[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [loaded, setLoaded] = useState(false);

  const refresh = useCallback(async () => {
    if (!isTauri()) return;
    try { setTasks(await listDesktopTasks()); setError(''); }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not load desktop task status.'); }
    finally { setLoaded(true); }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => { void refresh(); }, 3000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const propose = async (event: FormEvent) => {
    event.preventDefault();
    if (!title.trim() || busy) return;
    setBusy(true); setError('');
    try {
      await createWindowActivationTask(title);
      setTitle('');
      await refresh();
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not create desktop task.'); }
    finally { setBusy(false); }
  };

  if (!isTauri()) return null;
  return (
    <section className="border-b border-border px-4 py-3" aria-label="Jarvis Core desktop tasks">
      <form onSubmit={propose} className="flex flex-wrap items-end gap-2">
        <label className="min-w-56 flex-1 text-xs text-muted-foreground">
          Desktop task · activate a window by exact title
          <input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={256}
            className="mt-1 w-full rounded border border-border bg-background px-2 py-1.5 text-sm text-foreground"
            placeholder="Exact window title" aria-label="Exact window title" />
        </label>
        <button type="submit" disabled={!title.trim() || busy}
          className="rounded bg-primary px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-50">
          Propose task
        </button>
        <span className="text-xs text-muted-foreground">Chat does not execute desktop tasks. Review proposals from the native tray menu.</span>
      </form>
      {error && <p role="alert" className="mt-2 text-sm text-destructive">{error}</p>}
      <div className="mt-2 flex max-h-36 flex-col gap-2 overflow-auto">
        {tasks.map(({ task, actions, attempts = [] }) => (
          <article key={task.task_id} className="rounded border border-border px-3 py-2 text-xs">
            <div className="flex flex-wrap justify-between gap-2">
              <strong>{task.goal_summary}</strong>
              <span>{stateLabels[task.state] ?? task.state}</span>
            </div>
            {actions.map((action) => (
              <div key={action.action_id} className="mt-1 text-muted-foreground">
                <p>{action.operation} · {action.state ?? 'proposed'} · exact title “{String((action.target.semantic_locator.window_selector as Record<string, unknown> | undefined)?.title_exact ?? '')}”</p>
                <p>Risk: {action.risk_class}; changes the foreground window. Expected effect: independent foreground verification.</p>
              </div>
            ))}
            {attempts.map((attempt) => (
              <p key={attempt.attempt_id} className="mt-1 text-muted-foreground">
                Attempt {attempt.attempt_id}: {attempt.state}{attempt.failure?.message ? ` · ${attempt.failure.message}` : ''}
              </p>
            ))}
          </article>
        ))}
        {!loaded && !error && <p role="status" className="text-xs text-muted-foreground">Loading desktop tasks…</p>}
        {loaded && !error && !tasks.length && <p className="text-xs text-muted-foreground">No desktop tasks yet.</p>}
      </div>
    </section>
  );
}
