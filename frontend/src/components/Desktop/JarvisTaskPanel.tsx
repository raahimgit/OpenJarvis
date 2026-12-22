import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { cancelDesktopTask, interpretDesktopInstruction, listDesktopTasks, reviewDesktopTask, type JarvisDesktopTask } from '../../lib/jarvis-tasks';
import { isTauri } from '../../lib/api';

const stateLabels: Record<string, string> = {
  proposed: 'Pending native review', authorized: 'Authorized', executing: 'Running',
  observing: 'Verifying', verified: 'Verified', failed: 'Failed', denied: 'Denied',
  cancelled: 'Cancelled', unverified: 'Verification incomplete',
  reconciliation_required: 'Reconciliation required',
};

function errorMessage(error: unknown, fallback: string): string {
  if (typeof error === 'string' && error.trim()) return error.trim();
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  if (error && typeof error === 'object' && 'message' in error) {
    const message = (error as { message?: unknown }).message;
    if (typeof message === 'string' && message.trim()) return message.trim();
  }
  return fallback;
}

function isTaskExpired(expiresAtUtc?: string | null): boolean {
  if (!expiresAtUtc) return false;
  const parsed = Date.parse(expiresAtUtc);
  return Number.isNaN(parsed) || parsed <= Date.now();
}

export function JarvisTaskPanel() {
  const [instruction, setInstruction] = useState('');
  const [tasks, setTasks] = useState<JarvisDesktopTask[]>([]);
  const [busy, setBusy] = useState(false);
  const [reviewingTaskId, setReviewingTaskId] = useState('');
  const [cancellingTaskId, setCancellingTaskId] = useState('');
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const [loaded, setLoaded] = useState(false);
  const error = actionError || loadError;

  const refresh = useCallback(async () => {
    if (!isTauri()) return;
    try { setTasks(await listDesktopTasks()); setLoadError(''); }
    catch (e) { setLoadError(errorMessage(e, 'Could not load desktop task status.')); }
    finally { setLoaded(true); }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => { void refresh(); }, 3000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const propose = async (event: FormEvent) => {
    event.preventDefault();
    if (!instruction.trim() || busy) return;
    setBusy(true); setActionError('');
    try {
      const result = await interpretDesktopInstruction(instruction);
      if (result.status === 'not_a_desktop_task') throw new Error('I could not identify a supported desktop task in that request.');
      if (result.status === 'unsupported_desktop_task') {
        throw new Error(result.message);
      }
      setInstruction('');
      await refresh();
    } catch (e) { setActionError(errorMessage(e, 'Could not create desktop task.')); }
    finally { setBusy(false); }
  };

  const review = async (taskId: string) => {
    setReviewingTaskId(taskId); setActionError('');
    try {
      await reviewDesktopTask(taskId);
      await refresh();
    } catch (e) { setActionError(errorMessage(e, 'Native task review could not continue.')); }
    finally { setReviewingTaskId(''); }
  };

  const dismiss = async (taskId: string) => {
    setCancellingTaskId(taskId); setActionError('');
    try {
      await cancelDesktopTask(taskId);
      await refresh();
    } catch (e) { setActionError(errorMessage(e, 'Could not dismiss pending proposal.')); }
    finally { setCancellingTaskId(''); }
  };

  if (!isTauri()) return null;
  return (
    <section className="border-b border-border px-4 py-3" aria-label="Jarvis Core desktop tasks">
      <form onSubmit={propose} className="flex flex-wrap items-end gap-2">
        <label className="min-w-56 flex-1 text-xs text-muted-foreground">
          Describe a desktop task
          <input value={instruction} onChange={(e) => setInstruction(e.target.value)} maxLength={4096}
            className="mt-1 w-full rounded border border-border bg-background px-2 py-1.5 text-sm text-foreground"
            placeholder={'Activate the window titled "Untitled - Notepad"'} aria-label="Desktop task instruction" />
        </label>
        <button type="submit" disabled={!instruction.trim() || busy}
          className="rounded bg-primary px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-50">
          {busy ? 'Planning…' : 'Plan task'}
        </button>
        <span className="text-xs text-muted-foreground">Describe what you want done. Jarvis shows the supported plan and required approval before execution.</span>
      </form>
      {error && <p role="alert" className="mt-2 text-sm text-destructive">{error}</p>}
      <div className="mt-2 flex max-h-36 flex-col gap-2 overflow-auto">
        {tasks.map(({ task, actions, attempts = [] }) => {
          const expired = task.state === 'proposed' && isTaskExpired(task.expires_at_utc);
          return (
          <article key={task.task_id} className="rounded border border-border px-3 py-2 text-xs">
            <div className="flex flex-wrap justify-between gap-2">
              <strong>{task.goal_summary}</strong>
              <span>{expired ? 'Expired proposal' : (stateLabels[task.state] ?? task.state)}</span>
            </div>
            {actions.map((action) => (
              <div key={action.action_id} className="mt-1 text-muted-foreground">
                {action.operation === 'ui.window_activate' ? (
                  <>
                    <p>{action.operation} · {action.state ?? 'proposed'} · exact title “{String((action.target.semantic_locator.window_selector as Record<string, unknown> | undefined)?.title_exact ?? '')}”</p>
                    <p>Risk: {action.risk_class}; changes the foreground window. Expected effect: independent foreground verification.</p>
                  </>
                ) : action.operation === 'notepad.create_and_save' ? (
                  <>
                    <p>Open Notepad, enter the requested text, and save a new document · {action.state ?? 'proposed'}</p>
                    <p>File: {String(((action.arguments.payload as Record<string, unknown> | undefined)?.output_path) ?? '')}</p>
                    <p className="mt-1 whitespace-pre-wrap rounded bg-muted px-2 py-1">Text: {String(((action.arguments.payload as Record<string, unknown> | undefined)?.text) ?? '')}</p>
                    <p>Expected effect: independent file observation and exact SHA-256 content verification. Risk: {action.risk_class}.</p>
                  </>
                ) : <p>{action.operation} · {action.state ?? 'proposed'}</p>}
              </div>
            ))}
            {attempts.map((attempt) => (
              <p key={attempt.attempt_id} className="mt-1 text-muted-foreground">
                Attempt {attempt.attempt_id}: {attempt.state}{attempt.failure?.message ? ` · ${attempt.failure.message}` : ''}
              </p>
            ))}
            {task.state === 'proposed' && task.digest_scheme === 'jarvis-jcs-sha256-v2' && (
              <div className="mt-2 flex flex-wrap gap-2">
                <button type="button" onClick={() => void review(task.task_id)}
                  disabled={!!reviewingTaskId || !!cancellingTaskId || expired}
                  className="rounded bg-primary px-3 py-1.5 text-xs text-primary-foreground disabled:opacity-50">
                  {reviewingTaskId === task.task_id ? 'Opening native review…' : expired ? 'Expired' : 'Review and authorize'}
                </button>
                <button type="button" onClick={() => void dismiss(task.task_id)}
                  disabled={!!reviewingTaskId || !!cancellingTaskId}
                  className="rounded border border-border px-3 py-1.5 text-xs text-muted-foreground hover:text-foreground disabled:opacity-50">
                  {cancellingTaskId === task.task_id ? 'Dismissing…' : 'Dismiss proposal'}
                </button>
              </div>
            )}
          </article>
          );
        })}
        {!loaded && !error && <p role="status" className="text-xs text-muted-foreground">Loading desktop tasks…</p>}
        {loaded && !error && !tasks.length && <p className="text-xs text-muted-foreground">No desktop tasks yet.</p>}
      </div>
    </section>
  );
}
