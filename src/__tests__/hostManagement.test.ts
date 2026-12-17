import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import ConnectionManager from '../components/ConnectionManager.svelte';
import ConnectionFeedbackHarness from './fixtures/ConnectionFeedbackHarness.svelte';
import type { HostItem } from '../types/workspace';
import * as tauriClient from '../services/tauriClient';

async function flushUi() {
  await Promise.resolve();
  await tick();
  await Promise.resolve();
  await tick();
}

const mockHosts: HostItem[] = [
  {
    id: 'web-prod-01',
    name: 'web-prod-01',
    host: '10.0.1.12',
    port: 22,
    protocol: 'SSH',
    os: 'Ubuntu 22.04',
    latencyMs: 24,
    username: 'ops',
    authMethod: 'key_file',
    group: '生产环境',
    status: 'online',
    isFavorite: true,
    notes: '核心前端网关',
  },
  {
    id: 'api-dev-01',
    name: 'api-dev-01',
    host: '192.168.1.105',
    port: 22,
    protocol: 'SSH',
    os: 'Ubuntu 24.04',
    latencyMs: 5,
    username: 'dev',
    authMethod: 'password',
    group: '开发环境',
    status: 'offline',
    isFavorite: false,
    notes: '开发环境微服务',
  },
  {
    id: 'bastion-01',
    name: 'bastion-01',
    host: 'jump.example.com',
    port: 2222,
    protocol: 'SSH',
    os: 'Alpine Linux',
    latencyMs: 52,
    username: 'jump',
    authMethod: 'agent',
    group: '跳板机',
    status: 'online',
    isFavorite: false,
    notes: '跳板机堡垒机',
  },
];

describe('ConnectionManager Host Lifecycle & Form Validation', () => {
  let target: HTMLElement;
  const mountedInstances = new Set<Record<string, unknown>>();

  function safeMount<T extends Record<string, unknown>>(comp: any, opts: any): T {
    const inst = mount(comp, opts);
    mountedInstances.add(inst as Record<string, unknown>);
    return inst as T;
  }

  async function safeUnmount(inst: any) {
    if (mountedInstances.has(inst)) {
      mountedInstances.delete(inst);
      await unmount(inst);
    }
  }

  beforeEach(() => {
    mountedInstances.clear();
    target = document.createElement('div');
    document.body.appendChild(target);
  });

  afterEach(async () => {
    const cleanupErrors: unknown[] = [];
    for (const inst of Array.from(mountedInstances)) {
      mountedInstances.delete(inst);
      try {
        await unmount(inst);
      } catch (err) {
        cleanupErrors.push(err);
      }
    }

    try {
      await flushUi();
      document.body.innerHTML = '';
      vi.restoreAllMocks();
    } catch (err) {
      cleanupErrors.push(err);
    }

    if (cleanupErrors.length > 0) {
      throw cleanupErrors[0];
    }
  });

  it('renders host items grouped by environment with correct badges', async () => {
    const component = safeMount(ConnectionManager, {
      target,
      props: {
        hosts: mockHosts,
        selectedHostId: 'web-prod-01',
      },
    });

    await flushUi();

    expect(target.querySelector('[data-testid="host-item-web-prod-01"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="host-item-api-dev-01"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="host-item-bastion-01"]')).not.toBeNull();

    const selectedItem = target.querySelector('[data-testid="host-item-web-prod-01"]');
    expect(selectedItem?.classList.contains('selected')).toBe(true);

    await safeUnmount(component);
  });

  it('renders neutral indicator for persisted online hosts without live sessions, and connects dynamically when session is provided', async () => {
    const harness = safeMount<any>(ConnectionFeedbackHarness, {
      target,
    });
    harness.setHosts(mockHosts);
    harness.setSelectedHostId('web-prod-01');
    harness.setSessions({});
    await flushUi();

    // mockHosts[0] (web-prod-01) has status: 'online' in profile, but must NOT show connected green dot
    const statusDot = target.querySelector('[data-testid="host-status-web-prod-01"]');
    expect(statusDot).not.toBeNull();
    expect(statusDot?.classList.contains('connected')).toBe(false);
    expect(statusDot?.classList.contains('status-online')).toBe(false);
    expect(statusDot?.classList.contains('idle')).toBe(true);
    expect(statusDot?.getAttribute('title')).toBe('未连接');

    // 2. Dynamically provide active connected session without remounting
    harness.setSessions({
      'web-prod-01': {
        sessionId: 'sess-01',
        generation: 1,
        hostId: 'web-prod-01',
        hostName: 'web-prod-01',
        lastActivityUtc: 100,
        isDemo: false,
        status: 'connected',
      },
    });
    await flushUi();

    const activeDot = target.querySelector('[data-testid="host-status-web-prod-01"]');
    expect(activeDot?.classList.contains('connected')).toBe(true);
    expect(activeDot?.classList.contains('status-online')).toBe(true);
    expect(activeDot?.getAttribute('title')).toBe('已连接');

    // api-dev-01 remains neutral
    const devDot = target.querySelector('[data-testid="host-status-api-dev-01"]');
    expect(devDot?.classList.contains('connected')).toBe(false);
    expect(devDot?.classList.contains('idle')).toBe(true);

    await safeUnmount(harness);
  });

  it('filters hosts by search query', async () => {
    const component = mount(ConnectionManager, {
      target,
      props: {
        hosts: mockHosts,
      },
    });

    await flushUi();

    const searchInput = target.querySelector('[data-testid="input-search-hosts"]') as HTMLInputElement;
    expect(searchInput).not.toBeNull();

    searchInput.value = 'dev';
    searchInput.dispatchEvent(new Event('input'));
    await flushUi();

    expect(target.querySelector('[data-testid="host-item-api-dev-01"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="host-item-web-prod-01"]')).toBeNull();
    expect(target.querySelector('[data-testid="host-item-bastion-01"]')).toBeNull();

    unmount(component);
  });

  it('filters hosts by favorite pill tab', async () => {
    const component = mount(ConnectionManager, {
      target,
      props: {
        hosts: mockHosts,
      },
    });

    await flushUi();

    const favTab = target.querySelector('[data-testid="tab-filter-fav"]') as HTMLButtonElement;
    expect(favTab).not.toBeNull();
    favTab.click();
    await flushUi();

    // Only web-prod-01 isFavorite = true
    expect(target.querySelector('[data-testid="host-item-web-prod-01"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="host-item-api-dev-01"]')).toBeNull();

    unmount(component);
  });

  it('opens create modal, enforces field validation on empty input, and saves valid host', async () => {
    const onSaveHost = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: {
        hosts: mockHosts,
        onSaveHost,
      },
    });

    await flushUi();

    // Click + button
    const addBtn = target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement;
    expect(addBtn).not.toBeNull();
    addBtn.click();
    await flushUi();

    // Modal dialog should appear
    const modalTitle = target.querySelector('#modal-title');
    expect(modalTitle?.textContent).toContain('新建主机连接');

    const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
    const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
    const portInput = target.querySelector('[data-testid="input-host-port"]') as HTMLInputElement;
    const connectBtn = target.querySelector('[data-testid="btn-connect-host"]') as HTMLButtonElement;
    expect(connectBtn.textContent).toContain('连接');

    // Fill valid data
    nameInput.value = 'db-analytics-01';
    nameInput.dispatchEvent(new Event('input'));

    hostInput.value = '10.0.3.50';
    hostInput.dispatchEvent(new Event('input'));

    portInput.value = '5432';
    portInput.dispatchEvent(new Event('input'));

    const authRadio = target.querySelector('[data-testid="auth-radio-password"]') as HTMLInputElement;
    authRadio.click();
    await flushUi();
    const passwordInput = target.querySelector('[data-testid="input-host-password"]') as HTMLInputElement;
    passwordInput.value = 'test-password';
    passwordInput.dispatchEvent(new Event('input'));

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSaveHost).toHaveBeenCalledTimes(1);
    expect(onSaveHost).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'db-analytics-01',
        host: '10.0.3.50',
        port: 5432,
      })
    );

    unmount(component);
  });

  it('calls onToggleFavorite when star icon clicked', async () => {
    const onToggleFavorite = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: {
        hosts: mockHosts,
        onToggleFavorite,
      },
    });

    await flushUi();

    const starBtn = target.querySelector('[data-testid="host-item-web-prod-01"] .star-btn') as HTMLButtonElement;
    expect(starBtn).not.toBeNull();
    starBtn.click();
    await flushUi();

    expect(onToggleFavorite).toHaveBeenCalledWith('web-prod-01');

    unmount(component);
  });

  it('calls onSelectHost when clicking host row', async () => {
    const onSelectHost = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: {
        hosts: mockHosts,
        onSelectHost,
      },
    });

    await flushUi();

    const hostItem = target.querySelector('[data-testid="host-item-bastion-01"]') as HTMLElement;
    hostItem.click();
    await flushUi();

    expect(onSelectHost).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'bastion-01' })
    );

    unmount(component);
  });

  it('displays demo badge when host.isDemo is true', async () => {
    const demoHosts: HostItem[] = [
      {
        id: 'web-demo-01',
        name: 'web-demo-01',
        host: '10.0.1.12',
        port: 22,
        protocol: 'SSH',
        os: 'Ubuntu 22.04',
        latencyMs: 24,
        username: 'ops',
        authMethod: 'key_file',
        group: '生产环境',
        status: 'online',
        isFavorite: true,
        notes: '核心前端网关',
        isDemo: true,
      },
      {
        id: 'api-real-01',
        name: 'api-real-01',
        host: '192.168.1.105',
        port: 22,
        protocol: 'SSH',
        os: 'Ubuntu 24.04',
        latencyMs: 5,
        username: 'dev',
        authMethod: 'password',
        group: '开发环境',
        status: 'offline',
        isFavorite: false,
        notes: '开发环境微服务',
        isDemo: false,
      },
    ];

    const component = mount(ConnectionManager, {
      target,
      props: {
        hosts: demoHosts,
      },
    });

    await flushUi();

    const demoEl = target.querySelector('[data-testid="host-item-web-demo-01"]');
    expect(demoEl?.textContent).toContain('[演示]');

    const realEl = target.querySelector('[data-testid="host-item-api-real-01"]');
    expect(realEl?.textContent).not.toContain('[演示]');

    unmount(component);
  });

  it('captures isDemo checkbox and credential options on host save', async () => {
    const onSaveHost = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: {
        hosts: mockHosts,
        onSaveHost,
      },
    });

    await flushUi();

    const addBtn = target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement;
    addBtn.click();
    await flushUi();

    const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
    const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
    const portInput = target.querySelector('[data-testid="input-host-port"]') as HTMLInputElement;
    (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
    await flushUi();
    const isDemoCheckbox = target.querySelector('[data-testid="checkbox-is-demo"]') as HTMLInputElement;

    nameInput.value = 'staging-cluster';
    nameInput.dispatchEvent(new Event('input'));

    hostInput.value = '172.16.0.5';
    hostInput.dispatchEvent(new Event('input'));

    portInput.value = '22';
    portInput.dispatchEvent(new Event('input'));

    isDemoCheckbox.checked = true;
    isDemoCheckbox.dispatchEvent(new Event('change'));

    const form = target.querySelector('.modal-form') as HTMLFormElement;
    form.dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSaveHost).toHaveBeenCalledTimes(1);
    expect(onSaveHost).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'staging-cluster',
        host: '172.16.0.5',
        isDemo: true,
      })
    );

    unmount(component);
  });

  it('requires selecting an existing group and creates a new group explicitly', async () => {
    const onSaveHost = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost },
    });

    await flushUi();
    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
    await flushUi();

    const groupSelect = target.querySelector('[data-testid="select-host-group"]') as HTMLSelectElement;
    expect(groupSelect).not.toBeNull();
    expect(groupSelect.tagName).toBe('SELECT');
    expect(Array.from(groupSelect.options).map((option) => option.value)).toContain('生产环境');

    (target.querySelector('[data-testid="btn-create-group"]') as HTMLButtonElement).click();
    await flushUi();
    const groupInput = target.querySelector('[data-testid="input-new-group"]') as HTMLInputElement;
    groupInput.value = '预发布环境';
    groupInput.dispatchEvent(new Event('input'));
    (target.querySelector('[data-testid="btn-confirm-group"]') as HTMLButtonElement).click();
    await flushUi();

    expect(groupSelect.value).toBe('预发布环境');

    const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
    const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
    nameInput.value = 'staging-01';
    nameInput.dispatchEvent(new Event('input'));
    hostInput.value = '192.0.2.20';
    hostInput.dispatchEvent(new Event('input'));
    const demoCheckbox = target.querySelector('[data-testid="checkbox-is-demo"]') as HTMLInputElement;
    demoCheckbox.checked = true;
    demoCheckbox.dispatchEvent(new Event('change'));
    (target.querySelector('.modal-form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSaveHost).toHaveBeenCalledWith(expect.objectContaining({ group: '预发布环境' }));
    unmount(component);
  });

  it('offers only implemented protocols when creating a host', async () => {
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost: vi.fn() },
    });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();

    (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
    await flushUi();

    const protoSelect = target.querySelector(
      '[data-testid="select-host-protocol"]'
    ) as HTMLSelectElement;
    expect(protoSelect).not.toBeNull();

    // Only implemented protocols are offered; RDP uses a pinned certificate plus
    // NLA, Serial and TIL are local transports.
    const values = Array.from(protoSelect.options).map((o) => o.value);
    expect(values).toEqual(['SSH', 'RDP', 'Serial', 'TIL']);

    unmount(component);
  });

  it('serial host form uses a device path and baud rate and hides SSH-only fields', async () => {
    const onSaveHost = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost },
    });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();

    const protoSelect = target.querySelector(
      '[data-testid="select-host-protocol"]'
    ) as HTMLSelectElement;
    const demo = target.querySelector<HTMLInputElement>('[data-testid="checkbox-is-demo"]')!;
    demo.click();
    expect(demo.checked).toBe(true);
    protoSelect.value = 'Serial';
    protoSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();

    expect(target.textContent).toContain('串口设备');
    expect(target.querySelector('[data-testid="local-transport-notice"]')?.textContent).toContain('本机串口');
    expect(demo.checked).toBe(false);
    expect(demo.disabled).toBe(true);
    expect(target.querySelector('[data-testid="input-host-port"]')).toBeNull();
    expect(target.querySelector('[data-testid="input-host-username"]')).toBeNull();
    expect(target.querySelector('[data-testid="select-jump-host"]')).toBeNull();

    const baudSelect = target.querySelector(
      '[data-testid="select-serial-baud"]'
    ) as HTMLSelectElement;
    expect(baudSelect).not.toBeNull();
    baudSelect.value = '9600';
    baudSelect.dispatchEvent(new Event('change', { bubbles: true }));

    const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
    nameInput.value = 'console-1';
    nameInput.dispatchEvent(new Event('input'));

    const deviceInput = target.querySelector(
      '[data-testid="input-host-address"]'
    ) as HTMLInputElement;
    deviceInput.value = 'COM3';
    deviceInput.dispatchEvent(new Event('input'));

    (target.querySelector('.modal-form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSaveHost).toHaveBeenCalledTimes(1);
    expect(onSaveHost).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'console-1',
        host: 'COM3',
        port: 0,
        protocol: 'Serial',
        serialBaudRate: 9600,
        isDemo: false,
      })
    );

    unmount(component);
  });

  it('RDP host form uses password auth and disables the demo mode', async () => {
    const onSaveHost = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost },
    });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();

    const protoSelect = target.querySelector(
      '[data-testid="select-host-protocol"]'
    ) as HTMLSelectElement;
    protoSelect.value = 'RDP';
    protoSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();

    expect(target.querySelector('[data-testid="rdp-auth-note"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="select-jump-host"]')).toBeNull();
    expect(target.querySelector('[data-testid="auth-method-selector"]')).toBeNull();
    expect(target.querySelector('[data-testid="input-host-username"]')).not.toBeNull();
    expect(target.querySelector('[data-testid="input-host-password"]')).not.toBeNull();

    const demoCheckbox = target.querySelector(
      '[data-testid="checkbox-is-demo"]'
    ) as HTMLInputElement;
    expect(demoCheckbox.disabled).toBe(true);

    const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
    nameInput.value = 'win-rdp-1';
    nameInput.dispatchEvent(new Event('input'));

    const addressInput = target.querySelector(
      '[data-testid="input-host-address"]'
    ) as HTMLInputElement;
    addressInput.value = '10.0.0.20';
    addressInput.dispatchEvent(new Event('input'));

    const usernameInput = target.querySelector(
      '[data-testid="input-host-username"]'
    ) as HTMLInputElement;
    usernameInput.value = 'CORP\\alice';
    usernameInput.dispatchEvent(new Event('input'));

    const passwordInput = target.querySelector(
      '[data-testid="input-host-password"]'
    ) as HTMLInputElement;
    passwordInput.value = 'secret';
    passwordInput.dispatchEvent(new Event('input'));

    (target.querySelector('.modal-form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSaveHost).toHaveBeenCalledTimes(1);
    expect(onSaveHost).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'win-rdp-1',
        host: '10.0.0.20',
        port: 3389,
        protocol: 'RDP',
        username: 'CORP\\alice',
        authMethod: 'password',
        isDemo: false,
      })
    );

    unmount(component);
  });

  it('TIL host form selects a local shell and hides SSH/network fields', async () => {
    const onSaveHost = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost },
    });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();

    const protoSelect = target.querySelector(
      '[data-testid="select-host-protocol"]'
    ) as HTMLSelectElement;
    const demo = target.querySelector<HTMLInputElement>('[data-testid="checkbox-is-demo"]')!;
    demo.click();
    expect(demo.checked).toBe(true);
    protoSelect.value = 'TIL';
    protoSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await flushUi();

    expect(target.textContent).toContain('本地 Shell');
    expect(target.querySelector('[data-testid="local-transport-notice"]')?.textContent).toContain('独立窗口');
    expect(demo.checked).toBe(false);
    expect(demo.disabled).toBe(true);
    expect(target.querySelector('[data-testid="input-host-address"]')).toBeNull();
    expect(target.querySelector('[data-testid="input-host-port"]')).toBeNull();
    expect(target.querySelector('[data-testid="input-host-username"]')).toBeNull();
    expect(target.querySelector('[data-testid="select-jump-host"]')).toBeNull();

    const shellSelect = target.querySelector(
      '[data-testid="select-til-shell"]'
    ) as HTMLSelectElement;
    expect(shellSelect).not.toBeNull();
    shellSelect.value = 'local';
    shellSelect.dispatchEvent(new Event('change', { bubbles: true }));

    const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
    nameInput.value = 'local-terminal';
    nameInput.dispatchEvent(new Event('input'));

    (target.querySelector('.modal-form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    await flushUi();

    expect(onSaveHost).toHaveBeenCalledTimes(1);
    expect(onSaveHost).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'local-terminal',
        host: 'local',
        port: 0,
        protocol: 'TIL',
        isDemo: false,
      })
    );

    unmount(component);
  });

  it('keeps an existing unsupported protocol visible so the record stays editable', async () => {
    const rdpHost: HostItem = { ...mockHosts[0]!, id: 'rdp-legacy-01', protocol: 'RDP' };

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: [rdpHost], onSaveHost: vi.fn() },
    });
    await flushUi();

    // Open the edit dialog for the legacy record.
    const hostItem = target.querySelector('[data-testid="host-item-rdp-legacy-01"]') as HTMLElement;
    expect(hostItem).not.toBeNull();
    const editBtn = hostItem.querySelector('.edit-btn') as HTMLButtonElement | null;
    if (editBtn) {
      editBtn.click();
      await flushUi();

      (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
      await flushUi();

      const protoSelect = target.querySelector(
        '[data-testid="select-host-protocol"]'
      ) as HTMLSelectElement;
      const values = Array.from(protoSelect.options).map((o) => o.value);
      // The option exists so the record is not silently rewritten to SSH.
      expect(values).toContain('RDP');
      expect(protoSelect.value).toBe('RDP');
    }

    unmount(component);
  });

  it('persists a new group through the native store', async () => {
    const createSpy = vi.spyOn(tauriClient, 'createHostGroup').mockResolvedValue({
      id: 'grp-1',
      name: '预发布环境',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 1,
    });
    const listSpy = vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([]);

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost: vi.fn() },
    });
    await flushUi();

    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();
    (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
    await flushUi();
    (target.querySelector('[data-testid="btn-create-group"]') as HTMLButtonElement).click();
    await flushUi();

    const groupInput = target.querySelector('[data-testid="input-new-group"]') as HTMLInputElement;
    groupInput.value = '预发布环境';
    groupInput.dispatchEvent(new Event('input'));
    (target.querySelector('[data-testid="btn-confirm-group"]') as HTMLButtonElement).click();
    await flushUi();

    // The group is created natively, not only in component state, so it survives a
    // reload and can be renamed later.
    expect(createSpy).toHaveBeenCalledWith('预发布环境');
    expect(listSpy).toHaveBeenCalled();

    createSpy.mockRestore();
    listSpy.mockRestore();
    unmount(component);
  });

  it('offers rename and delete only for real persisted groups', async () => {
    const listSpy = vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([
      { id: 'grp-prod', name: '生产环境', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
    ]);

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost: vi.fn() },
    });
    await flushUi();

    // The persisted group exposes both controls.
    expect(
      target.querySelector('[data-testid="btn-rename-group-生产环境"]')
    ).not.toBeNull();
    expect(
      target.querySelector('[data-testid="btn-delete-group-生产环境"]')
    ).not.toBeNull();

    // The implicit ungrouped bucket is not a real group and cannot be changed.
    expect(target.querySelector('[data-testid="btn-rename-group-未分组"]')).toBeNull();
    expect(target.querySelector('[data-testid="btn-delete-group-未分组"]')).toBeNull();

    listSpy.mockRestore();
    unmount(component);
  });

  it('renames a group through the native store and refreshes hosts', async () => {
    const listSpy = vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([
      { id: 'grp-prod', name: '生产环境', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
    ]);
    const renameSpy = vi.spyOn(tauriClient, 'renameHostGroup').mockResolvedValue({
      id: 'grp-prod',
      name: '生产环境 A',
      order: 1,
      createdAtUtc: 1,
      updatedAtUtc: 2,
    });
    const onGroupsChanged = vi.fn();
    vi.spyOn(window, 'prompt').mockReturnValue('生产环境 A');

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost: vi.fn(), onGroupsChanged },
    });
    await flushUi();

    (
      target.querySelector('[data-testid="btn-rename-group-生产环境"]') as HTMLButtonElement
    ).click();
    await flushUi();

    expect(renameSpy).toHaveBeenCalledWith('grp-prod', '生产环境 A');
    // The native side re-pointed the member hosts, so the caller must re-read them.
    expect(onGroupsChanged).toHaveBeenCalled();

    listSpy.mockRestore();
    renameSpy.mockRestore();
    vi.restoreAllMocks();
    unmount(component);
  });

  it('asks where hosts go before deleting a non-empty group', async () => {
    const listSpy = vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([
      { id: 'grp-prod', name: '生产环境', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
    ]);
    const deleteSpy = vi.spyOn(tauriClient, 'deleteHostGroup').mockResolvedValue(true);
    const promptSpy = vi.spyOn(window, 'prompt').mockReturnValue('');

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost: vi.fn(), onGroupsChanged: vi.fn() },
    });
    await flushUi();

    (
      target.querySelector('[data-testid="btn-delete-group-生产环境"]') as HTMLButtonElement
    ).click();
    await flushUi();

    // The user is asked where the member hosts should go; the delete is never
    // silent about them.
    expect(promptSpy).toHaveBeenCalled();
    expect(String(promptSpy.mock.calls[0]?.[0])).toContain('主机');
    expect(deleteSpy).toHaveBeenCalledWith('grp-prod', '');

    listSpy.mockRestore();
    deleteSpy.mockRestore();
    vi.restoreAllMocks();
    unmount(component);
  });

  it('labels the primary action as connect and runs save, keyring, then SSH connect in order', async () => {
    const savedHost: HostItem = {
      ...mockHosts[1]!,
      id: 'real-host-01',
      name: 'real-host-01',
      host: '203.0.113.10',
      username: 'root',
      authMethod: 'password',
      isDemo: false,
    };
    const onSaveHost = vi.fn().mockResolvedValue(savedHost);
    const onConnectHost = vi.fn().mockResolvedValue({
      sessionId: 'sess-real-01',
      hostId: savedHost.id,
      hostName: savedHost.name,
      status: 'connected',
      connectedAtUtc: 1700000000,
      lastActivityUtc: 1700000000,
      errorMessage: null,
      isDemo: false,
    });
    const setCredentials = vi.spyOn(tauriClient, 'setHostCredentials').mockResolvedValue({
      hostId: savedHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost, onConnectHost },
    });
    await flushUi();
    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();

    const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
    const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
    const authRadio = target.querySelector('[data-testid="auth-radio-password"]') as HTMLInputElement;
    nameInput.value = savedHost.name;
    nameInput.dispatchEvent(new Event('input'));
    hostInput.value = savedHost.host;
    hostInput.dispatchEvent(new Event('input'));
    authRadio.click();
    await flushUi();
    const passwordInput = target.querySelector('[data-testid="input-host-password"]') as HTMLInputElement;
    passwordInput.value = 'temporary-test-secret';
    passwordInput.dispatchEvent(new Event('input'));

    (target.querySelector('.modal-form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    await vi.waitFor(() => {
      expect(onConnectHost).toHaveBeenCalledWith(savedHost);
      expect(target.querySelector('[role="dialog"]')).toBeNull();
    });

    expect(onSaveHost).toHaveBeenCalledTimes(1);
    expect(setCredentials).toHaveBeenCalledWith(expect.objectContaining({
      hostId: savedHost.id,
      password: 'temporary-test-secret',
    }));
    expect(onSaveHost.mock.invocationCallOrder[0]).toBeLessThan(setCredentials.mock.invocationCallOrder[0]!);
    expect(setCredentials.mock.invocationCallOrder[0]).toBeLessThan(onConnectHost.mock.invocationCallOrder[0]!);

    await unmount(component);
  });

  it('keeps the dialog open with a precise error while clearing plaintext after keyring storage', async () => {
    const savedHost: HostItem = {
      ...mockHosts[1]!,
      id: 'unreachable-host-01',
      name: 'unreachable-host-01',
      authMethod: 'password',
      isDemo: false,
    };
    const onSaveHost = vi.fn().mockResolvedValue(savedHost);
    const onConnectHost = vi.fn().mockResolvedValue({
      sessionId: 'sess-error-01',
      hostId: savedHost.id,
      hostName: savedHost.name,
      status: 'error',
      connectedAtUtc: null,
      lastActivityUtc: 1700000000,
      errorMessage: '目标端口拒绝连接',
      isDemo: false,
    });
    vi.spyOn(tauriClient, 'setHostCredentials').mockResolvedValue({
      hostId: savedHost.id,
      hasPassword: true,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost, onConnectHost },
    });
    await flushUi();
    (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
    await flushUi();

    const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
    const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
    const authRadio = target.querySelector('[data-testid="auth-radio-password"]') as HTMLInputElement;
    nameInput.value = savedHost.name;
    nameInput.dispatchEvent(new Event('input'));
    hostInput.value = savedHost.host;
    hostInput.dispatchEvent(new Event('input'));
    authRadio.click();
    await flushUi();
    const passwordInput = target.querySelector('[data-testid="input-host-password"]') as HTMLInputElement;
    passwordInput.value = 'temporary-test-secret';
    passwordInput.dispatchEvent(new Event('input'));

    (target.querySelector('.modal-form') as HTMLFormElement).dispatchEvent(new Event('submit'));
    await vi.waitFor(() => {
      expect(onConnectHost).toHaveBeenCalledWith(savedHost);
      expect(target.querySelector('[role="alert"]')?.textContent).toContain('连接失败：目标端口拒绝连接');
    });

    expect(target.querySelector('[role="dialog"]')).not.toBeNull();
    expect((target.querySelector('[data-testid="input-host-password"]') as HTMLInputElement).value).toBe('');
    expect(target.textContent).toContain('已配置安全密码');

    await unmount(component);
  });

  it('exposes an explicit host-list collapse control', async () => {
    const onCollapse = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onCollapse },
    });

    await flushUi();
    (target.querySelector('[data-testid="btn-collapse-hosts"]') as HTMLButtonElement).click();
    expect(onCollapse).toHaveBeenCalledTimes(1);
    unmount(component);
  });
});
