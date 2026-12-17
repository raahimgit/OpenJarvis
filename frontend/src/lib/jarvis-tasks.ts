import { desktopApiFetch, isTauri } from './api';

export interface JarvisDesktopAction {
  action_id: string;
  sequence_index: number;
  operation: string;
  risk_class: string;
  externally_consequential: boolean;
  idempotency: string;
  target: { semantic_locator: Record<string, unknown> };
  state?: string;
  arguments: Record<string, unknown>;
  expected_effects: Array<{ predicate_id: string; parameters: Record<string, unknown> }>;
}

export interface JarvisDesktopTask {
  task: { task_id: string; state: string; goal_summary: string; plan_digest: string; digest_scheme?: string };
  actions: JarvisDesktopAction[];
  attempts?: Array<{ attempt_id: string; state: string; failure?: { code?: string; message?: string } | null }>;
}

async function readTasks(path: string): Promise<JarvisDesktopTask[]> {
  const response = await taskApiFetch(path);
  if (!response.ok) throw new Error(`Could not load desktop tasks (${response.status}).`);
  const body: unknown = await response.json();
  if (!Array.isArray(body)) throw new Error('The task service returned an invalid response.');
  return body as JarvisDesktopTask[];
}

async function taskApiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  return desktopApiFetch(path, init);
}

export async function listDesktopTasks(): Promise<JarvisDesktopTask[]> {
  if (!isTauri()) return [];
  return readTasks('/v2/desktop/tasks');
}

export async function createWindowActivationTask(windowTitle: string): Promise<JarvisDesktopTask> {
  if (!isTauri()) throw new Error('Desktop tasks are available only in the native app.');
  const response = await taskApiFetch('/v2/desktop/tasks', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ window_title: windowTitle }),
  });
  if (!response.ok) throw new Error(`Could not create desktop task (${response.status}).`);
  return response.json() as Promise<JarvisDesktopTask>;
}

export async function getDesktopTaskStatus(taskId: string): Promise<JarvisDesktopTask> {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(taskId)) throw new Error('Invalid desktop task ID.');
  const response = await taskApiFetch(`/v2/desktop/tasks/${encodeURIComponent(taskId)}/status`);
  if (!response.ok) throw new Error(`Could not load task status (${response.status}).`);
  return response.json() as Promise<JarvisDesktopTask>;
}
