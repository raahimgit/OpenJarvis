// Isolated component tests: API functions and Tauri detection are mocked here.
// Real frontend/backend coverage lives under frontend/e2e/.
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { JarvisDesktopTask } from '../../lib/jarvis-tasks';

const { createWindowActivationTask, listDesktopTasks } = vi.hoisted(() => ({
  createWindowActivationTask: vi.fn(),
  listDesktopTasks: vi.fn(),
}));

vi.mock('../../lib/jarvis-tasks', () => ({
  createWindowActivationTask,
  listDesktopTasks,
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

describe('JarvisTaskPanel (isolated frontend component tests)', () => {
  beforeEach(() => {
    listDesktopTasks.mockReset();
    createWindowActivationTask.mockReset();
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
    createWindowActivationTask.mockResolvedValueOnce(sampleTask);
    render(<JarvisTaskPanel />);
    await screen.findByText('No desktop tasks yet.');

    fireEvent.change(screen.getByLabelText('Exact window title'), {
      target: { value: 'Untitled - Notepad' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Propose task' }));

    await waitFor(() => expect(createWindowActivationTask).toHaveBeenCalledWith('Untitled - Notepad'));
    expect(await screen.findByText('Activate the selected Notepad window')).toBeTruthy();
    expect(listDesktopTasks).toHaveBeenCalledTimes(2);
  });
});
