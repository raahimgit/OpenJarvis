// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { getSetupStatus, fetchModels, fetchRecommendedModel, resetInferenceSource, startBackend, store } = vi.hoisted(() => ({
  getSetupStatus: vi.fn(),
  fetchModels: vi.fn(),
  fetchRecommendedModel: vi.fn(),
  resetInferenceSource: vi.fn(),
  startBackend: vi.fn(),
  store: {
    selectedModel: 'local-model',
    setModels: vi.fn(),
    setModelsLoading: vi.fn(),
  },
}));

vi.mock('../lib/api', () => ({
  getSetupStatus,
  fetchModels,
  fetchRecommendedModel,
  resetInferenceSource,
  startBackend,
}));
vi.mock('../lib/store', () => ({
  useAppStore: Object.assign((selector: (state: any) => unknown) => selector(store), {
    getState: () => store,
  }),
}));

import { SetupScreen } from './SetupScreen';

const failedStatus = {
  phase: 'error', detail: 'Server failed', progress_percent: null,
  ollama_ready: true, server_ready: false, native_approval_ready: false,
  model_ready: true, error: 'Jarvis server exited after startup.',
  source: 'ollama', requires_source: false,
};

describe('SetupScreen backend recovery', () => {
  beforeEach(() => {
    getSetupStatus.mockReset();
    fetchModels.mockReset();
    fetchRecommendedModel.mockReset();
    resetInferenceSource.mockReset();
    startBackend.mockReset();
    store.setModels.mockReset();
    store.setModelsLoading.mockReset();
  });

  afterEach(() => cleanup());

  it('restarts the configured backend without discarding inference settings', async () => {
    getSetupStatus.mockResolvedValue(failedStatus);
    startBackend.mockResolvedValue(undefined);
    render(<SetupScreen onReady={vi.fn()} />);

    expect(await screen.findByText('Jarvis server exited after startup.')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Retry backend' }));

    await waitFor(() => expect(startBackend).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(resetInferenceSource).not.toHaveBeenCalled());
    expect(screen.queryByRole('button', { name: 'Change inference source' })).toBeTruthy();
  });

  it('surfaces a retry command failure while preserving the original startup error', async () => {
    getSetupStatus.mockResolvedValue(failedStatus);
    startBackend.mockRejectedValue(new Error('Backend recovery command failed.'));
    render(<SetupScreen onReady={vi.fn()} />);

    fireEvent.click(await screen.findByRole('button', { name: 'Retry backend' }));

    expect(await screen.findByText('Backend recovery command failed.')).toBeTruthy();
    expect(screen.getByText('Jarvis server exited after startup.')).toBeTruthy();
    expect(resetInferenceSource).not.toHaveBeenCalled();
  });
});
