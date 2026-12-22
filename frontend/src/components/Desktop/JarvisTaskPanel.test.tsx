// Isolated component tests: API functions and Tauri detection are mocked here.
// Real frontend/backend coverage lives under frontend/e2e/.
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { JarvisDesktopTask } from '../../lib/jarvis-tasks';

const { cancelDesktopTask, interpretDesktopInstruction, listDesktopTasks, reviewDesktopTask } = vi.hoisted(() => ({
  cancelDesktopTask: vi.fn(),
  interpretDesktopInstruction: vi.fn(),
  listDesktopTasks: vi.fn(),
  reviewDesktopTask: vi.fn(),
}));

vi.mock('../../lib/jarvis-tasks', () => ({
  cancelDesktopTask,
  interpretDesktopInstruction,
  listDesktopTasks,
  reviewDesktopTask,
}));
vi.mock('../../lib/api', () => ({ isTauri: () => true }));

import { JarvisTaskPanel } from './JarvisTaskPanel';

const sampleTask: JarvisDesktopTask = {
  task: {
    task_id: 'task-e2e-1',
    state: 'proposed',
    goal_summary: 'Activate the selected Notepad window',
    plan_digest: 'sha256:abc',
    digest_scheme: 'jarvis-jcs-sha256-v2',
  },
  actions: [{
    action_id: 'action-e2e-1',
    sequence_index: 0,
    operation: 'ui.window_activate',
    risk_class: 'low',
    externally_consequential: false,
    idempotency: 'one_time',
    target: { semantic_locator: { window_selector: { title_exact: 'Untitled - Notepad' } } },
    state: 'proposed',
    arguments: {},
    expected_effects: [],
  }],
  attempts: [{ attempt_id: 'attempt-e2e-1', state: 'WORKER_DISPATCHED', failure: null }],
};

const sampleNotepadTask: JarvisDesktopTask = {
  task: {
    task_id: 'task-notepad-1', state: 'proposed',
    goal_summary: 'Create session-note.txt in Documents using Notepad, then verify its exact contents',
    plan_digest: 'sha256:notepad', digest_scheme: 'jarvis-jcs-sha256-v2',
  },
  actions: [{
    action_id: 'action-notepad-1', sequence_index: 0,
    operation: 'notepad.create_and_save', risk_class: 'high',
    externally_consequential: true, idempotency: 'non_idempotent',
    target: { semantic_locator: {
      path: 'C:\\Users\\PC\\Documents\\session-note.txt',
      allowed_root: 'C:\\Users\\PC\\Documents',
    } },
    state: 'proposed',
    arguments: { payload: {
      output_path: 'C:\\Users\\PC\\Documents\\session-note.txt',
      allowed_root: 'C:\\Users\\PC\\Documents',
      text: 'OpenJarvis real workflow acceptance',
      content_sha256: `sha256:${'a'.repeat(64)}`,
    } },
    expected_effects: [{ predicate_id: 'fs.content_sha256_equals', parameters: { sha256: `sha256:${'a'.repeat(64)}` } }],
  }],
  attempts: [],
};

describe('JarvisTaskPanel (isolated frontend component tests)', () => {
  beforeEach(() => {
    cancelDesktopTask.mockReset();
    listDesktopTasks.mockReset();
    interpretDesktopInstruction.mockReset();
    reviewDesktopTask.mockReset();
  });

  afterEach(() => cleanup());

  it('shows loading before the first task-list response', async () => {
    let resolveTasks!: (tasks: JarvisDesktopTask[]) => void;
    listDesktopTasks.mockReturnValueOnce(new Promise((resolve) => { resolveTasks = resolve; }));
    render(<JarvisTaskPanel />);

    expect(screen.getByRole('status').textContent).toContain('Loading desktop tasks');
    expect(screen.queryByText('No desktop tasks yet.')).toBeNull();

    resolveTasks([]);
    await screen.findByText('No desktop tasks yet.');
  });

  it('renders the explicit empty state after a successful empty response', async () => {
    listDesktopTasks.mockResolvedValueOnce([]);
    render(<JarvisTaskPanel />);
    expect(await screen.findByText('No desktop tasks yet.')).toBeTruthy();
  });

  it('surfaces backend errors instead of claiming an empty task list', async () => {
    listDesktopTasks.mockRejectedValueOnce(new Error('Could not load desktop tasks (503).'));
    render(<JarvisTaskPanel />);
    expect((await screen.findByRole('alert')).textContent).toContain('503');
    expect(screen.queryByText('No desktop tasks yet.')).toBeNull();
  });

  it('renders task/action/attempt status without claiming approval or success', async () => {
    listDesktopTasks.mockResolvedValueOnce([sampleTask]);
    render(<JarvisTaskPanel />);

    expect(await screen.findByText('Activate the selected Notepad window')).toBeTruthy();
    expect(screen.getByText('Pending native review')).toBeTruthy();
    expect(screen.getByText(/ui\.window_activate · proposed/)).toBeTruthy();
    expect(screen.getByText(/Attempt attempt-e2e-1: WORKER_DISPATCHED/)).toBeTruthy();
    expect(screen.queryByText(/Execution complete|Operation succeeded/i)).toBeNull();
  });

  it('submits a proposal and refreshes the list from the API client', async () => {
    listDesktopTasks.mockResolvedValueOnce([]).mockResolvedValueOnce([sampleTask]);
    render(<JarvisTaskPanel />);
    await screen.findByText('No desktop tasks yet.');

    fireEvent.change(screen.getByLabelText('Desktop task instruction'), {
      target: { value: 'Activate the window titled "Untitled - Notepad"' },
    });
    interpretDesktopInstruction.mockResolvedValueOnce({
      status: 'proposal_created',
      message: 'I prepared one action.',
      task: sampleTask,
    });
    fireEvent.click(screen.getByRole('button', { name: 'Plan task' }));

    await waitFor(() => expect(interpretDesktopInstruction).toHaveBeenCalledWith(
      'Activate the window titled "Untitled - Notepad"',
    ));
    expect(await screen.findByText('Activate the selected Notepad window')).toBeTruthy();
    expect(listDesktopTasks).toHaveBeenCalledTimes(2);
  });

  it('renders the exact Notepad plan and requires native review before execution', async () => {
    listDesktopTasks.mockResolvedValueOnce([]).mockResolvedValueOnce([sampleNotepadTask]);
    interpretDesktopInstruction.mockResolvedValueOnce({
      status: 'proposal_created',
      message: 'I prepared a plan to create and verify the note.',
      task: sampleNotepadTask,
    });
    render(<JarvisTaskPanel />);
    await screen.findByText('No desktop tasks yet.');

    fireEvent.change(screen.getByLabelText('Desktop task instruction'), {
      target: { value: 'Open Notepad, write the acceptance text, save it as session-note.txt in Documents, then verify it' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Plan task' }));

    expect(await screen.findByText(/Open Notepad, enter the requested text, and save a new document/)).toBeTruthy();
    expect(screen.getByText(/C:\\Users\\PC\\Documents\\session-note.txt/)).toBeTruthy();
    expect(screen.getByText(/OpenJarvis real workflow acceptance/)).toBeTruthy();
    expect(screen.getByText(/Risk: high/)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Review and authorize' })).toBeTruthy();
    expect(screen.queryByText(/Operation succeeded|Execution complete/i)).toBeNull();
  });

  it('rejects unsupported desktop workflows without proposing partial work', async () => {
    listDesktopTasks.mockResolvedValueOnce([]);
    interpretDesktopInstruction.mockResolvedValueOnce({
      status: 'unsupported_desktop_task',
      message: 'This request needs an unsupported operation. Nothing was executed or partially proposed.',
    });
    render(<JarvisTaskPanel />);
    await screen.findByText('No desktop tasks yet.');

    fireEvent.change(screen.getByLabelText('Desktop task instruction'), {
      target: { value: 'Open Notepad, create a note, upload it, and email it' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Plan task' }));

    expect((await screen.findByRole('alert')).textContent).toContain('Nothing was executed');
    expect(listDesktopTasks).toHaveBeenCalledTimes(1);
  });

  it('surfaces proposal errors without making a task appear', async () => {
    listDesktopTasks.mockResolvedValueOnce([]);
    interpretDesktopInstruction.mockRejectedValueOnce(new Error('Target not found.'));
    render(<JarvisTaskPanel />);
    await screen.findByText('No desktop tasks yet.');

    fireEvent.change(screen.getByLabelText('Desktop task instruction'), {
      target: { value: 'Activate the window titled "Missing"' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Plan task' }));

    expect((await screen.findByRole('alert')).textContent).toContain('Target not found');
    expect(listDesktopTasks).toHaveBeenCalledTimes(1);
  });

  it('opens native authorization for the selected pending task and refreshes status', async () => {
    listDesktopTasks.mockResolvedValue([sampleTask]);
    reviewDesktopTask.mockResolvedValue(undefined);
    render(<JarvisTaskPanel />);

    fireEvent.click(await screen.findByRole('button', { name: 'Review and authorize' }));

    await waitFor(() => expect(reviewDesktopTask).toHaveBeenCalledWith('task-e2e-1'));
    await waitFor(() => expect(listDesktopTasks).toHaveBeenCalledTimes(2));
  });

  it('shows native review failures in the task panel instead of treating them as success', async () => {
    listDesktopTasks.mockResolvedValue([sampleTask]);
    reviewDesktopTask.mockRejectedValue(new Error('Approval challenge was rejected (HTTP 409).'));
    render(<JarvisTaskPanel />);

    fireEvent.click(await screen.findByRole('button', { name: 'Review and authorize' }));

    expect((await screen.findByRole('alert')).textContent).toContain('Approval challenge was rejected (HTTP 409).');
    expect(listDesktopTasks).toHaveBeenCalledTimes(1);
  });

  it('preserves raw string errors rejected by Tauri invoke across background refreshes', async () => {
    vi.useFakeTimers();
    try {
      listDesktopTasks.mockResolvedValue([sampleTask]);
      reviewDesktopTask.mockRejectedValue(
        'Approval challenge for task task-e2e-1 was rejected (HTTP 409 Conflict): {"detail":"Target resolution failed (target_not_found)"}',
      );
      render(<JarvisTaskPanel />);

      await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Review and authorize' })).toBeTruthy());
      fireEvent.click(screen.getByRole('button', { name: 'Review and authorize' }));

      await vi.waitFor(() => {
        expect(screen.getByRole('alert').textContent).toContain('Target resolution failed (target_not_found)');
      });

      await vi.advanceTimersByTimeAsync(3000);
      expect(screen.getByRole('alert').textContent).toContain('Target resolution failed (target_not_found)');
      expect(listDesktopTasks).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it('allows dismissing a stale pending proposal and disables review when expired', async () => {
    const expiredTask: JarvisDesktopTask = {
      ...sampleTask,
      task: { ...sampleTask.task, task_id: 'task-expired-1', expires_at_utc: '2020-01-01T00:00:00+00:00' },
    };
    listDesktopTasks.mockResolvedValueOnce([expiredTask]).mockResolvedValueOnce([]);
    cancelDesktopTask.mockResolvedValueOnce({ ...expiredTask, task: { ...expiredTask.task, state: 'cancelled' } });
    render(<JarvisTaskPanel />);

    expect(await screen.findByText('Expired proposal')).toBeTruthy();
    const reviewBtn = screen.getByRole('button', { name: 'Expired' }) as HTMLButtonElement;
    expect(reviewBtn.disabled).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Dismiss proposal' }));
    await waitFor(() => expect(cancelDesktopTask).toHaveBeenCalledWith('task-expired-1'));
    expect(await screen.findByText('No desktop tasks yet.')).toBeTruthy();
  });
});
