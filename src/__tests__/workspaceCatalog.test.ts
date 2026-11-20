import { describe, expect, it } from 'vitest';
import {
  createWorkspace,
  getWorkspaceLayout,
  switchWorkspace,
  DEFAULT_WORKSPACE_LAYOUT,
} from '../services/tauriClient';

describe('browser workspace catalog', () => {
  it('stores the previous tabs on the personal workspace and opens the new one empty', async () => {
    const current = {
      ...DEFAULT_WORKSPACE_LAYOUT,
      openHostIds: ['host-a'],
      activeHostId: 'host-a',
      hostPanelWidth: 320,
    };
    const created = await createWorkspace('值班', current);
    expect(created.catalog.activeId).not.toBe('personal');
    expect(created.layout.openHostIds).toEqual([]);
    expect(created.catalog.workspaces.map((workspace) => workspace.name)).toContain('个人工作区');
    expect(created.catalog.workspaces.map((workspace) => workspace.name)).toContain('值班');

    const restored = await switchWorkspace('personal', created.layout);
    expect(restored.catalog.activeId).toBe('personal');
    expect(restored.layout.openHostIds).toEqual(['host-a']);
    expect(restored.layout.hostPanelWidth).toBe(320);
    expect(await getWorkspaceLayout()).toMatchObject({ openHostIds: ['host-a'], activeHostId: 'host-a' });
  });

  it('rejects a duplicate workspace name', async () => {
    await expect(createWorkspace('个人工作区', DEFAULT_WORKSPACE_LAYOUT)).rejects.toThrow('同名');
  });
});
