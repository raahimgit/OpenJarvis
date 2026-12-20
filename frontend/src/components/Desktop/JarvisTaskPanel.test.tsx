// Isolated component tests: API functions and Tauri detection are mocked here.
// Real frontend/backend coverage lives under frontend/e2e/.
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { JarvisDesktopTask } from '../../lib/jarvis-tasks';

const { interpretDesktopInstruction, listDesktopTasks, reviewDesktopTask } = vi.hoisted(() => ({
  interpretDesktopInstruction: vi.fn(),
  listDesktopTasks: vi.fn(),
  reviewDesktopTask: vi.fn(),
}));

vi.mock('../../lib/jarvis-tasks', () => ({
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

describe('JarvisTaskPanel (isolated frontend component tests)', () => {
  beforeEach(() => {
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

  it('does not partially propose unsupported multi-step desktop work', async () => {
    listDesktopTasks.mockResolvedValueOnce([]);
    interpretDesktopInstruction.mockResolvedValueOnce({
      status: 'unsupported_desktop_task',
      message: 'This build cannot execute multi-step file work. Nothing was executed or partially proposed.',
    });
    render(<JarvisTaskPanel />);
    await screen.findByText('No desktop tasks yet.');

    fireEvent.change(screen.getByLabelText('Desktop task instruction'), {
      target: { value: 'Open Notepad, write a note, and save it' },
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
});
