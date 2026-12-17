import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { desktopApiFetch } = vi.hoisted(() => ({ desktopApiFetch: vi.fn() }));
vi.mock('./api', () => ({
  desktopApiFetch: (...args: unknown[]) => desktopApiFetch(...args),
  isTauri: () => true,
}));

beforeEach(() => desktopApiFetch.mockReset());
afterEach(() => vi.unstubAllGlobals());

describe('Jarvis Core task API client', () => {
  it('creates only the bounded exact-title activation proposal', async () => {
    const result = { task: { task_id: 'task-1', state: 'proposed' }, actions: [] };
    desktopApiFetch.mockResolvedValueOnce(new Response(JSON.stringify(result), { status: 201 }));
    const { createWindowActivationTask } = await import('./jarvis-tasks');
    await expect(createWindowActivationTask('Untitled - Notepad')).resolves.toEqual(result);
    expect(desktopApiFetch).toHaveBeenCalledWith('/v2/desktop/tasks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ window_title: 'Untitled - Notepad' }),
    });
  });

  it('gets authoritative owner-scoped status and has no approval or execution call', async () => {
    const status = { task: { task_id: 'task-1', state: 'verified' }, actions: [] };
    desktopApiFetch.mockResolvedValueOnce(new Response(JSON.stringify(status), { status: 200 }));
    const { getDesktopTaskStatus } = await import('./jarvis-tasks');
    await expect(getDesktopTaskStatus('task-1')).resolves.toEqual(status);
    expect(desktopApiFetch).toHaveBeenCalledWith('/v2/desktop/tasks/task-1/status', {});
  });

  it('lists V2 desktop tasks from the V2 owner-scoped endpoint', async () => {
    const tasks = [{ task: { task_id: 'task-1', state: 'proposed' }, actions: [] }];
    desktopApiFetch.mockResolvedValueOnce(new Response(JSON.stringify(tasks), { status: 200 }));
    const { listDesktopTasks } = await import('./jarvis-tasks');
    await expect(listDesktopTasks()).resolves.toEqual(tasks);
    expect(desktopApiFetch).toHaveBeenCalledWith('/v2/desktop/tasks', {});
  });

  it('rejects malformed task IDs before making a request', async () => {
    const { getDesktopTaskStatus } = await import('./jarvis-tasks');
    await expect(getDesktopTaskStatus('../other')).rejects.toThrow('Invalid desktop task ID');
    expect(desktopApiFetch).not.toHaveBeenCalled();
  });
});
