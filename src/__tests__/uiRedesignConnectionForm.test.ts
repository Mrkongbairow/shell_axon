import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mount, unmount, tick } from 'svelte';
import ConnectionManager from '../components/ConnectionManager.svelte';
import type { HostItem, SessionInfo } from '../types/workspace';
import * as tauriClient from '../services/tauriClient';

async function flushUi(rounds = 4) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
    await tick();
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function createDeferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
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
    keyPath: '~/.ssh/id_ed25519',
    group: '生产环境',
    status: 'online',
    isFavorite: true,
    notes: '核心网关',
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
    notes: '测试集群',
  },
];

describe('uiRedesignConnectionForm - Phase 2 Focused Host Form', () => {
  let target: HTMLElement;

  beforeEach(() => {
    target = document.createElement('div');
    document.body.appendChild(target);
    vi.spyOn(tauriClient, 'listHostGroups').mockResolvedValue([
      { id: 'grp-1', name: '生产环境', order: 1, createdAtUtc: 1, updatedAtUtc: 1 },
      { id: 'grp-2', name: '开发环境', order: 2, createdAtUtc: 2, updatedAtUtc: 2 },
    ]);
    vi.spyOn(tauriClient, 'getHostCredentialStatus').mockResolvedValue({
      hostId: 'web-prod-01',
      hasPassword: false,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: '~/.ssh/id_ed25519',
    });
    vi.spyOn(tauriClient, 'setHostCredentials').mockResolvedValue({
      hostId: 'saved-host',
      hasPassword: false,
      hasPrivateKey: false,
      hasPassphrase: false,
      keyPath: null,
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    target.remove();
  });

  it.each(['SSH', 'RDP'] as const)('only offers a saved %s password for its original endpoint', async (protocol) => {
    const original: HostItem = {
      ...mockHosts[1]!, host: 'node.example', protocol, port: protocol === 'SSH' ? 22 : 3389,
    };
    const status = { hostId: original.id, hasPassword: true, hasPrivateKey: false, hasPassphrase: false };
    const pending = createDeferred<typeof status>();
    vi.mocked(tauriClient.getHostCredentialStatus).mockReturnValueOnce(pending.promise);
    vi.mocked(tauriClient.setHostCredentials).mockResolvedValueOnce(status);
    const onSaveHost = vi.fn().mockImplementation(async (value: HostItem) => ({ ...original, ...value }));
    const onConnectHost = vi.fn().mockResolvedValue({ status: 'error', errorMessage: 'test offline' });
    const component = mount(ConnectionManager, { target, props: { hosts: [original], onSaveHost, onConnectHost } });
    const set = (id: string, value: string) => {
      const input = target.querySelector<HTMLInputElement>(`[data-testid="input-host-${id}"]`)!;
      input.value = value;
      input.dispatchEvent(new Event('input', { bubbles: true }));
    };
    const submit = () => target.querySelector('form.modal-form')!.dispatchEvent(
      new Event('submit', { bubbles: true, cancelable: true })
    );
    const notice = () => target.querySelector('[data-testid="password-endpoint-changed"]');
    try {
      await tick();
      target.querySelector<HTMLButtonElement>('[data-testid="btn-edit-host"]')!.click();
      await tick();
      set('address', 'other.example');
      pending.resolve(status);
      await vi.waitFor(() => expect(notice()).not.toBeNull());
      expect(target.querySelector<HTMLInputElement>('#f-password')!.placeholder).not.toContain('留空保留');
      submit();
      await tick();
      expect(target.querySelector('.form-error')?.textContent).toContain('重新输入密码');
      expect(onSaveHost).not.toHaveBeenCalled();
      expect(onConnectHost).not.toHaveBeenCalled();
      set('address', 'NODE.Example');
      set('name', 'Only the name changed');
      await tick();
      expect(notice()).toBeNull();
      expect(target.querySelector<HTMLInputElement>('#f-password')!.placeholder).toContain('留空保留');
      set('port', '2200');
      await tick();
      expect(notice()).not.toBeNull();
      set('port', String(original.port));
      set('username', 'DEV');
      await tick();
      expect(notice()).not.toBeNull();
      const newPassword = ' synthetic replacement ';
      set('password', newPassword);
      submit();
      await vi.waitFor(() => expect(onConnectHost).toHaveBeenCalledOnce());
      expect(tauriClient.setHostCredentials).toHaveBeenCalledWith(expect.objectContaining({
        hostId: original.id, password: newPassword, clearPassword: false,
      }));
      expect(notice()).toBeNull();
      expect(target.querySelector<HTMLInputElement>('#f-password')!.value).toBe('');
      set('username', original.username!);
      await tick();
      expect(notice()).not.toBeNull();
    } finally {
      pending.resolve(status);
      await unmount(component);
    }
  });

  it('does not write a hidden password draft when switching to demo mode', async () => {
    const onSaveHost = vi.fn();
    const component = mount(ConnectionManager, { target, props: { hosts: [], onSaveHost } });
    try {
      await tick();
      target.querySelector<HTMLButtonElement>('[data-testid="btn-add-host"]')!.click();
      await tick();
      target.querySelector<HTMLInputElement>('[data-testid="auth-radio-password"]')!.click();
      await tick();
      for (const [id, value] of [['name', 'Demo'], ['address', 'node.example'], ['password', 'synthetic']] as const) {
        const input = target.querySelector<HTMLInputElement>(`[data-testid="input-host-${id}"]`)!;
        input.value = value;
        input.dispatchEvent(new Event('input', { bubbles: true }));
      }
      target.querySelector<HTMLInputElement>('[data-testid="checkbox-is-demo"]')!.click();
      await tick();
      expect(target.querySelector('#f-password')).toBeNull();
      target.querySelector('form.modal-form')!.dispatchEvent(new Event('submit', { cancelable: true }));
      await vi.waitFor(() => expect(target.querySelector('form.modal-form')).toBeNull());
      expect(onSaveHost).toHaveBeenCalledWith(expect.objectContaining({ isDemo: true }));
      expect(tauriClient.setHostCredentials).not.toHaveBeenCalled();
    } finally {
      await unmount(component);
    }
  });

  it('1. initial focused fields render with default SSH key_file and closed advanced section', async () => {
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts },
    });
    try {
      await flushUi();
      const addBtn = target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement;
      addBtn.click();
      await flushUi();

      // Modal is open
      const dialog = target.querySelector('[role="dialog"]');
      expect(dialog).not.toBeNull();
      expect(dialog?.classList.contains('host-modal-card')).toBe(true);
      expect(target.querySelector('#modal-title')?.textContent).toBe('新建主机连接');

      // Primary focused fields
      const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
      const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
      const portInput = target.querySelector('[data-testid="input-host-port"]') as HTMLInputElement;
      const userInput = target.querySelector('[data-testid="input-host-username"]') as HTMLInputElement;
      expect(nameInput).not.toBeNull();
      expect(nameInput.value).toBe('');
      expect(hostInput).not.toBeNull();
      expect(hostInput.value).toBe('');
      expect(portInput).not.toBeNull();
      expect(portInput.value).toBe('22');
      expect(userInput).not.toBeNull();
      expect(userInput.value).toBe('ops');

      // Authentication selector: key_file is active default
      const keyRadio = target.querySelector('[data-testid="auth-radio-key_file"]') as HTMLInputElement;
      const pwdRadio = target.querySelector('[data-testid="auth-radio-password"]') as HTMLInputElement;
      const agentRadio = target.querySelector('[data-testid="auth-radio-agent"]') as HTMLInputElement;
      expect(keyRadio.checked).toBe(true);
      expect(pwdRadio.checked).toBe(false);
      expect(agentRadio.checked).toBe(false);

      // Keypath input visible, password input not rendered
      expect(target.querySelector('[data-testid="input-host-keypath"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="input-host-password"]')).toBeNull();

      // Progressive key details disclosure closed by default
      const keyDetails = target.querySelector('[data-testid="key-details-disclosure"]') as HTMLDetailsElement;
      expect(keyDetails).not.toBeNull();
      expect(keyDetails.open).toBe(false);

      // Progressive advanced disclosure closed by default
      const advDetails = target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement;
      expect(advDetails).not.toBeNull();
      expect(advDetails.open).toBe(false);

      // Footer primary button and explanation
      const connectBtn = target.querySelector('[data-testid="btn-connect-host"]') as HTMLButtonElement;
      expect(connectBtn.textContent).toContain('连接');
      expect(connectBtn.disabled).toBe(false);
      expect(target.querySelector('.save-connect-hint')?.textContent).toContain('保存配置并建立连接');
    } finally {
      await unmount(component);
    }
  });

  it('2. opening, closing, and reopening advanced section preserves draft values without triggering submit', async () => {
    const onSaveHost = vi.fn();
    const onConnectHost = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost, onConnectHost },
    });
    try {
      await flushUi();
      (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
      await flushUi();

      const advDetails = target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement;
      const advSummary = target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement;
      expect(advDetails.open).toBe(false);

      // Open advanced section
      advSummary.click();
      await flushUi();
      expect(advDetails.open).toBe(true);

      // Enter notes and check demo
      const notesInput = target.querySelector('[data-testid="input-host-notes"]') as HTMLInputElement;
      const demoCheckbox = target.querySelector('[data-testid="checkbox-is-demo"]') as HTMLInputElement;
      notesInput.value = '测试备用网关';
      notesInput.dispatchEvent(new Event('input'));
      demoCheckbox.checked = true;
      demoCheckbox.dispatchEvent(new Event('change'));
      await flushUi();

      // Close advanced section
      advSummary.click();
      await flushUi();
      expect(advDetails.open).toBe(false);

      // Reopen advanced section
      advSummary.click();
      await flushUi();
      expect(advDetails.open).toBe(true);

      // Values preserved
      const reopenedNotes = target.querySelector('[data-testid="input-host-notes"]') as HTMLInputElement;
      const reopenedDemo = target.querySelector('[data-testid="checkbox-is-demo"]') as HTMLInputElement;
      expect(reopenedNotes.value).toBe('测试备用网关');
      expect(reopenedDemo.checked).toBe(true);

      // No submit or connect triggered by disclosure
      expect(onSaveHost).not.toHaveBeenCalled();
      expect(onConnectHost).not.toHaveBeenCalled();
    } finally {
      await unmount(component);
    }
  });

  it('3. two supported authentication choices switch dynamically while unavailable Agent is truthfully disabled for new real SSH forms', async () => {
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts },
    });
    try {
      await flushUi();
      (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
      await flushUi();

      const keyRadio = target.querySelector('[data-testid="auth-radio-key_file"]') as HTMLInputElement;
      const pwdRadio = target.querySelector('[data-testid="auth-radio-password"]') as HTMLInputElement;
      const agentRadio = target.querySelector('[data-testid="auth-radio-agent"]') as HTMLInputElement;

      // 1. Initially key_file is selected
      expect(keyRadio.checked).toBe(true);
      expect(pwdRadio.checked).toBe(false);
      expect(target.querySelector('[data-testid="input-host-keypath"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="input-host-password"]')).toBeNull();
      expect(target.querySelector('.agent-tip')).toBeNull();

      // Open key details disclosure
      const keySummary = target.querySelector('[data-testid="key-details-summary"]') as HTMLElement;
      keySummary.click();
      await flushUi();
      expect(target.querySelector('[data-testid="input-host-privkey"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="input-host-passphrase"]')).not.toBeNull();

      // 2. Switch to password
      pwdRadio.click();
      await flushUi();
      expect(pwdRadio.checked).toBe(true);
      expect(keyRadio.checked).toBe(false);
      expect(target.querySelector('[data-testid="input-host-password"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="input-host-keypath"]')).toBeNull();
      expect(target.querySelector('[data-testid="key-details-disclosure"]')).toBeNull();
      expect(target.querySelector('.agent-tip')).toBeNull();

      // 3. Factual Agent support: Agent is disabled for new real SSH forms, not promoted as usable
      expect(agentRadio.checked).toBe(false);
      expect(agentRadio.disabled).toBe(true);
      const agentPill = agentRadio.closest('.auth-pill');
      expect(agentPill?.textContent).toContain('SSH Agent');
      expect(agentPill?.textContent).toContain('不可用');

      // 4. Switch back to key_file
      keyRadio.click();
      await flushUi();
      expect(keyRadio.checked).toBe(true);
      expect(target.querySelector('[data-testid="input-host-keypath"]')).not.toBeNull();
      expect(target.querySelector('[data-testid="input-host-password"]')).toBeNull();
    } finally {
      await unmount(component);
    }
  });

  it('4. switching between create, edit, and reopening resets local view disclosures cleanly', async () => {
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts },
    });
    try {
      await flushUi();

      // 1. Open create modal, open disclosures
      (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
      await flushUi();
      (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
      (target.querySelector('[data-testid="key-details-summary"]') as HTMLElement).click();
      await flushUi();
      expect((target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement).open).toBe(true);
      expect((target.querySelector('[data-testid="key-details-disclosure"]') as HTMLDetailsElement).open).toBe(true);

      // Close modal
      (target.querySelector('.close-icon-btn') as HTMLButtonElement).click();
      await flushUi();
      expect(target.querySelector('[role="dialog"]')).toBeNull();

      // 2. Open edit modal for mockHosts[0]
      const editBtns = target.querySelectorAll('.action-btn.edit-btn');
      (editBtns[0] as HTMLButtonElement).click();
      await flushUi();

      expect(target.querySelector('#modal-title')?.textContent).toBe('编辑主机连接');
      expect((target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement).value).toBe('web-prod-01');
      // View disclosures reset to closed
      expect((target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement).open).toBe(false);
      expect((target.querySelector('[data-testid="key-details-disclosure"]') as HTMLDetailsElement).open).toBe(false);

      // Close modal
      (target.querySelector('.close-icon-btn') as HTMLButtonElement).click();
      await flushUi();

      // 3. Open create modal again
      (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
      await flushUi();
      expect(target.querySelector('#modal-title')?.textContent).toBe('新建主机连接');
      expect((target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement).value).toBe('');
      expect((target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement).open).toBe(false);
      expect((target.querySelector('[data-testid="key-details-disclosure"]') as HTMLDetailsElement).open).toBe(false);
    } finally {
      await unmount(component);
    }
  });

  it('5. inline group creation, cancellation, and Escape key coherence', async () => {
    const createGroupSpy = vi.spyOn(tauriClient, 'createHostGroup').mockResolvedValue({
      id: 'grp-new',
      name: '测试新建组',
      order: 3,
      createdAtUtc: 3,
      updatedAtUtc: 3,
    });

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts },
    });
    try {
      await flushUi();
      (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
      await flushUi();

      // Open advanced section
      (target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement).click();
      await flushUi();

      // Open inline group creator
      (target.querySelector('[data-testid="btn-create-group"]') as HTMLButtonElement).click();
      await flushUi();
      const groupInput = target.querySelector('[data-testid="input-new-group"]') as HTMLInputElement;
      expect(groupInput).not.toBeNull();

      // Escape on group input closes only group creator, not modal
      groupInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      await flushUi();
      expect(target.querySelector('[data-testid="input-new-group"]')).toBeNull();
      expect(target.querySelector('[role="dialog"]')).not.toBeNull();

      // Open inline group creator again
      (target.querySelector('[data-testid="btn-create-group"]') as HTMLButtonElement).click();
      await flushUi();
      expect(target.querySelector('[data-testid="input-new-group"]')).not.toBeNull();

      // Cancel button closes only group creator
      (target.querySelector('[data-testid="btn-cancel-group"]') as HTMLButtonElement).click();
      await flushUi();
      expect(target.querySelector('[data-testid="input-new-group"]')).toBeNull();
      expect(target.querySelector('[role="dialog"]')).not.toBeNull();

      // Escape on modal box closes host modal
      const modalBox = target.querySelector('.modal-box') as HTMLElement;
      modalBox.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      await flushUi();
      expect(target.querySelector('[role="dialog"]')).toBeNull();
    } finally {
      await unmount(component);
    }
  });

  it('6. save-and-connect flow succeeds, writing keyring, awaiting connect, and closing modal', async () => {
    const savedHost: HostItem = {
      id: 'host-save-01',
      name: 'prod-api-01',
      host: '10.0.5.20',
      port: 22,
      protocol: 'SSH',
      authMethod: 'password',
      username: 'ops',
      group: '生产环境',
      isDemo: false,
      os: 'Linux',
      latencyMs: 20,
      isFavorite: false,
    };
    const onSaveHost = vi.fn().mockResolvedValue(savedHost);
    const onConnectHost = vi.fn().mockResolvedValue({
      sessionId: 'sess-01',
      hostId: savedHost.id,
      hostName: savedHost.name,
      status: 'connected',
      connectedAtUtc: 1700000000,
      lastActivityUtc: 1700000000,
      errorMessage: null,
      isDemo: false,
    });
    const setCredentialsSpy = vi.spyOn(tauriClient, 'setHostCredentials').mockResolvedValue({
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
    try {
      await flushUi();
      (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
      await flushUi();

      const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
      const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
      const pwdRadio = target.querySelector('[data-testid="auth-radio-password"]') as HTMLInputElement;

      nameInput.value = 'prod-api-01';
      nameInput.dispatchEvent(new Event('input'));
      hostInput.value = '10.0.5.20';
      hostInput.dispatchEvent(new Event('input'));
      pwdRadio.click();
      await flushUi();

      const pwdInput = target.querySelector('[data-testid="input-host-password"]') as HTMLInputElement;
      pwdInput.value = 'super-secret-pw';
      pwdInput.dispatchEvent(new Event('input'));
      await flushUi();

      (target.querySelector('.modal-form') as HTMLFormElement).dispatchEvent(new Event('submit'));
      await flushUi();

      expect(onSaveHost).toHaveBeenCalledTimes(1);
      expect(setCredentialsSpy).toHaveBeenCalledWith(expect.objectContaining({
        password: 'super-secret-pw',
      }));
      expect(onConnectHost).toHaveBeenCalledWith(savedHost);
      expect(onSaveHost.mock.invocationCallOrder[0]).toBeLessThan(setCredentialsSpy.mock.invocationCallOrder[0]!);
      expect(setCredentialsSpy.mock.invocationCallOrder[0]).toBeLessThan(onConnectHost.mock.invocationCallOrder[0]!);

      // Modal closed on success
      expect(target.querySelector('[role="dialog"]')).toBeNull();
    } finally {
      await unmount(component);
    }
  });

  it('7. save-and-connect error keeps modal open, displaying truthful error banner with retry capability', async () => {
    const savedHost: HostItem = {
      id: 'host-err-01',
      name: 'unreachable-host',
      host: '10.0.99.1',
      port: 22,
      protocol: 'SSH',
      authMethod: 'password',
      username: 'ops',
      group: '生产环境',
      isDemo: false,
      os: 'Linux',
      latencyMs: 20,
      isFavorite: false,
    };
    const onSaveHost = vi.fn().mockResolvedValue(savedHost);
    const onConnectHost = vi.fn().mockResolvedValue({
      sessionId: 'sess-err',
      hostId: savedHost.id,
      hostName: savedHost.name,
      status: 'error',
      connectedAtUtc: null,
      lastActivityUtc: 1700000000,
      errorMessage: '网络连接超时 (ETIMEDOUT)',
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
    try {
      await flushUi();
      (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
      await flushUi();

      const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
      const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
      const pwdRadio = target.querySelector('[data-testid="auth-radio-password"]') as HTMLInputElement;

      nameInput.value = 'unreachable-host';
      nameInput.dispatchEvent(new Event('input'));
      hostInput.value = '10.0.99.1';
      hostInput.dispatchEvent(new Event('input'));
      pwdRadio.click();
      await flushUi();

      const pwdInput = target.querySelector('[data-testid="input-host-password"]') as HTMLInputElement;
      pwdInput.value = 'secret';
      pwdInput.dispatchEvent(new Event('input'));
      await flushUi();

      (target.querySelector('.modal-form') as HTMLFormElement).dispatchEvent(new Event('submit'));
      await flushUi();

      // Modal stays open
      expect(target.querySelector('[role="dialog"]')).not.toBeNull();
      // Truthful error message rendered
      const alert = target.querySelector('[role="alert"]');
      expect(alert).not.toBeNull();
      expect(alert?.textContent).toContain('连接失败：网络连接超时 (ETIMEDOUT)');

      // User can retry
      const connectBtn = target.querySelector('[data-testid="btn-connect-host"]') as HTMLButtonElement;
      expect(connectBtn.disabled).toBe(false);
      expect(connectBtn.textContent).toContain('连接');
    } finally {
      await unmount(component);
    }
  });

  it('8. duplicate submit is prevented while primary action is in flight', async () => {
    const deferred = createDeferred<HostItem>();
    const onSaveHost = vi.fn().mockReturnValue(deferred.promise);
    const onConnectHost = vi.fn();

    let settled = false;
    const settleDeferred = () => {
      if (!settled) {
        settled = true;
        deferred.resolve({
          id: 'flight-host',
          name: 'flight-host',
          host: '10.0.0.1',
          port: 22,
          protocol: 'SSH',
          authMethod: 'key_file',
          username: 'ops',
          group: '生产环境',
          isDemo: false,
          os: 'Linux',
          latencyMs: 20,
          isFavorite: false,
        });
      }
    };

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost, onConnectHost },
    });
    try {
      await flushUi();
      (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
      await flushUi();

      const nameInput = target.querySelector('[data-testid="input-host-name"]') as HTMLInputElement;
      const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
      nameInput.value = 'flight-host';
      nameInput.dispatchEvent(new Event('input'));
      hostInput.value = '10.0.0.1';
      hostInput.dispatchEvent(new Event('input'));
      const keypathInput = target.querySelector('[data-testid="input-host-keypath"]') as HTMLInputElement;
      keypathInput.value = '~/.ssh/id_rsa';
      keypathInput.dispatchEvent(new Event('input'));
      await flushUi();

      const form = target.querySelector('.modal-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      expect(onSaveHost).toHaveBeenCalledTimes(1);

      // Connect button is now in submitting state
      const connectBtn = target.querySelector('[data-testid="btn-connect-host"]') as HTMLButtonElement;
      expect(connectBtn.disabled).toBe(true);
      expect(connectBtn.textContent).toContain('正在连接...');

      // Attempt second submission
      form.dispatchEvent(new Event('submit'));
      await flushUi();
      expect(onSaveHost).toHaveBeenCalledTimes(1);

      // Settle deferred on happy path
      settleDeferred();
      await flushUi();

      expect(onSaveHost).toHaveBeenCalledTimes(1);
    } finally {
      settleDeferred();
      await flushUi();
      await unmount(component);
    }
  });

  it('9. editing demo record while advanced remains closed renders visible demo warning outside closed details', async () => {
    const demoHost: HostItem = {
      id: 'demo-sim-01',
      name: 'demo-sim-01',
      host: 'demo.local',
      port: 22,
      protocol: 'SSH',
      os: 'Ubuntu 22.04',
      latencyMs: 1,
      username: 'demo',
      authMethod: 'password',
      group: '测试环境',
      status: 'online',
      isFavorite: false,
      isDemo: true,
      notes: '演示节点',
    };

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: [demoHost] },
    });
    try {
      await flushUi();
      const editBtn = target.querySelector('.action-btn.edit-btn') as HTMLButtonElement;
      expect(editBtn).not.toBeNull();
      editBtn.click();
      await flushUi();

      // Advanced disclosure remains closed
      const advDetails = target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement;
      expect(advDetails).not.toBeNull();
      expect(advDetails.open).toBe(false);

      // Mode summary is rendered outside closed details
      const demoWarning = target.querySelector('[data-testid="form-mode-demo-warning"]');
      expect(demoWarning).not.toBeNull();
      expect(demoWarning?.textContent).toContain('演示模拟');
      expect(demoWarning?.textContent).toContain('不会连接真实服务器');

      // Assert warning node is outside a closed details ancestor (not merely target.textContent)
      expect(demoWarning?.closest('details')).toBeNull();
    } finally {
      await unmount(component);
    }
  });

  it('10. editing an RDP record shows its certificate and password requirements outside advanced options', async () => {
    const legacyRdpHost: HostItem = {
      id: 'legacy-rdp-01',
      name: 'win-rdp-01',
      host: '192.168.1.200',
      port: 3389,
      protocol: 'RDP',
      os: 'Windows Server',
      latencyMs: 10,
      username: 'Administrator',
      authMethod: 'password',
      group: '生产环境',
      status: 'offline',
      isFavorite: false,
      isDemo: false,
      notes: '旧版 RDP 主机',
    };

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: [legacyRdpHost] },
    });
    try {
      await flushUi();
      const editBtn = target.querySelector('.action-btn.edit-btn') as HTMLButtonElement;
      expect(editBtn).not.toBeNull();
      editBtn.click();
      await flushUi();

      // Advanced disclosure remains closed
      const advDetails = target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement;
      expect(advDetails).not.toBeNull();
      expect(advDetails.open).toBe(false);

      const authNote = target.querySelector('[data-testid="rdp-auth-note"]');
      expect(authNote?.textContent).toContain('证书 SHA-256 指纹');
      expect(authNote?.closest('details')).toBeNull();
      expect(target.textContent).not.toContain('尚未接入 RDP');

      // Original record values preserved without silent protocol rewrite
      const hostInput = target.querySelector('[data-testid="input-host-address"]') as HTMLInputElement;
      const portInput = target.querySelector('[data-testid="input-host-port"]') as HTMLInputElement;
      expect(hostInput.value).toBe('192.168.1.200');
      expect(portInput.value).toBe('3389');
    } finally {
      await unmount(component);
    }
  });

  it('11. changing mode then closing details immediately updates visible mode warning outside details', async () => {
    const onSaveHost = vi.fn();
    const onConnectHost = vi.fn();
    const component = mount(ConnectionManager, {
      target,
      props: { hosts: mockHosts, onSaveHost, onConnectHost },
    });
    try {
      await flushUi();
      (target.querySelector('[data-testid="btn-add-host"]') as HTMLButtonElement).click();
      await flushUi();

      // Initially real SSH: no demo warning
      expect(target.querySelector('[data-testid="form-mode-demo-warning"]')).toBeNull();

      const advDetails = target.querySelector('[data-testid="advanced-settings-disclosure"]') as HTMLDetailsElement;
      const advSummary = target.querySelector('[data-testid="advanced-settings-summary"]') as HTMLElement;
      expect(advDetails.open).toBe(false);

      // Open advanced, enable demo mode
      advSummary.click();
      await flushUi();
      expect(advDetails.open).toBe(true);

      const demoCheckbox = target.querySelector('[data-testid="checkbox-is-demo"]') as HTMLInputElement;
      demoCheckbox.checked = true;
      demoCheckbox.dispatchEvent(new Event('change'));
      await flushUi();

      // Close advanced section
      advSummary.click();
      await flushUi();
      expect(advDetails.open).toBe(false);

      // Warning node is now visible OUTSIDE closed details
      const demoWarning = target.querySelector('[data-testid="form-mode-demo-warning"]');
      expect(demoWarning).not.toBeNull();
      expect(demoWarning?.closest('details')).toBeNull();
      expect(demoWarning?.textContent).toContain('不会连接真实服务器');

      // Reopen advanced, disable demo mode
      advSummary.click();
      await flushUi();
      expect(advDetails.open).toBe(true);

      demoCheckbox.checked = false;
      demoCheckbox.dispatchEvent(new Event('change'));
      await flushUi();

      // Close advanced section again
      advSummary.click();
      await flushUi();
      expect(advDetails.open).toBe(false);

      // Demo warning node removed
      expect(target.querySelector('[data-testid="form-mode-demo-warning"]')).toBeNull();
      expect(onSaveHost).not.toHaveBeenCalled();
      expect(onConnectHost).not.toHaveBeenCalled();
    } finally {
      await unmount(component);
    }
  });

  it('12. unavailable-Agent legacy rendering, submit prevention, and switch to supported authentication', async () => {
    const legacyAgentHost: HostItem = {
      id: 'legacy-agent-01',
      name: 'bastion-agent',
      host: '10.0.8.1',
      port: 22,
      protocol: 'SSH',
      os: 'Alpine Linux',
      latencyMs: 15,
      username: 'ops',
      authMethod: 'agent',
      group: '生产环境',
      status: 'online',
      isFavorite: false,
      isDemo: false,
      notes: '旧版配置记录',
    };
    const onSaveHost = vi.fn();
    const onConnectHost = vi.fn();

    const component = mount(ConnectionManager, {
      target,
      props: { hosts: [legacyAgentHost], onSaveHost, onConnectHost },
    });
    try {
      await flushUi();
      const editBtn = target.querySelector('.action-btn.edit-btn') as HTMLButtonElement;
      expect(editBtn).not.toBeNull();
      editBtn.click();
      await flushUi();

      const agentRadio = target.querySelector('[data-testid="auth-radio-agent"]') as HTMLInputElement;
      const pwdRadio = target.querySelector('[data-testid="auth-radio-password"]') as HTMLInputElement;

      // 1. Existing agent record is visibly selected and marked unsupported
      expect(agentRadio.checked).toBe(true);
      const agentPill = agentRadio.closest('.auth-pill');
      expect(agentPill?.textContent).toContain('SSH Agent');
      expect(agentPill?.textContent).toContain('不可用');

      // Tip states agent is unavailable/unsupported in this build
      const agentTip = target.querySelector('.agent-tip');
      expect(agentTip).not.toBeNull();
      expect(agentTip?.textContent).toContain('当前系统构建不支持 SSH Agent 认证');

      // 2. Submitting unsupported real authentication via Enter / programmatic submit is blocked
      const form = target.querySelector('.modal-form') as HTMLFormElement;
      form.dispatchEvent(new Event('submit'));
      await flushUi();

      expect(onSaveHost).not.toHaveBeenCalled();
      expect(onConnectHost).not.toHaveBeenCalled();
      const alert = target.querySelector('[role="alert"]');
      expect(alert).not.toBeNull();
      expect(alert?.textContent).toContain('SSH Agent');
      expect(alert?.textContent).toContain('当前系统构建不支持 SSH Agent 认证');

      // 3. User switches to supported authentication (password)
      pwdRadio.click();
      await flushUi();
      expect(pwdRadio.checked).toBe(true);
      expect(agentRadio.checked).toBe(false);

      // Once switched away, Agent selection is disabled for real SSH
      expect(agentRadio.disabled).toBe(true);

      // Enter password and submit successfully
      const pwdInput = target.querySelector('[data-testid="input-host-password"]') as HTMLInputElement;
      pwdInput.value = 'new-password-123';
      pwdInput.dispatchEvent(new Event('input'));
      await flushUi();

      form.dispatchEvent(new Event('submit'));
      await flushUi();

      expect(onSaveHost).toHaveBeenCalledTimes(1);
      expect(onSaveHost).toHaveBeenCalledWith(expect.objectContaining({
        authMethod: 'password',
      }));
    } finally {
      await unmount(component);
    }
  });
});
