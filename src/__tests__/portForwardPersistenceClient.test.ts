import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const { invokeMock } = vi.hoisted(() => ({ invokeMock: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: invokeMock }));

import {
  listSavedPortForwards,
  reloadSavedPortForwards,
  savePortForwardDefinition,
  startSavedPortForward,
  stopSavedPortForward,
  deleteSavedPortForward,
  parseNativeSnapshot,
  parseNativeDefinition,
  parseNativeRuntime,
} from '../services/portForwardPersistenceClient';
import type { SavedPortForwardDefinition } from '../types/workspace';

describe('Port Forward Persistence Client Service', () => {
  beforeEach(() => {
    invokeMock.mockReset();
    (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = {
      invoke: invokeMock,
    };
  });

  afterEach(() => {
    delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
  });

  describe('Desktop Environment Protection', () => {
    it('refuses all operations when Tauri bridge is unavailable without falling back to memory/storage', async () => {
      delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;

      const dummyDef: SavedPortForwardDefinition = {
        id: 'pf-test',
        owner: { kind: 'reservation' },
        forwardType: 'local',
        localPort: 8080,
        remoteTarget: '127.0.0.1:80',
        description: 'test',
      };

      await expect(listSavedPortForwards()).rejects.toThrow('桌面环境');
      await expect(reloadSavedPortForwards()).rejects.toThrow('桌面环境');
      await expect(savePortForwardDefinition(dummyDef)).rejects.toThrow('桌面环境');
      await expect(startSavedPortForward({ ruleId: 'pf-test' }, dummyDef)).rejects.toThrow('桌面环境');
      await expect(stopSavedPortForward('pf-test')).rejects.toThrow('桌面环境');
      await expect(deleteSavedPortForward('pf-test')).rejects.toThrow('桌面环境');
    });
  });

  describe('listSavedPortForwards & reloadSavedPortForwards', () => {
    it('invokes exact list_saved_port_forwards command and accurately parses snake_case snapshot', async () => {
      const mockRawSnapshot = {
        rules: [
          {
            definition: {
              id: 'pf-host-1',
              owner: { kind: 'host', host_id: 'host-alpha' },
              forward_type: 'local',
              local_port: 8080,
              remote_target: '127.0.0.1:80',
              description: 'Web Service Proxy',
            },
            runtime: {
              id: 'pf-host-1',
              forward_type: 'local',
              local_port: 8080,
              remote_target: '127.0.0.1:80',
              description: 'Web Service Proxy',
              status: 'active',
              error_message: null,
              session_id: 'sess-100',
              session_generation: 2,
              is_tunnel: true,
              active_connections: 3,
              total_connections: 10,
              bytes_sent: 1024,
              bytes_received: 2048,
            },
            owner_available: true,
            host_name: 'Production Server',
          },
          {
            definition: {
              id: 'pf-res-1',
              owner: { kind: 'reservation' },
              forward_type: 'local',
              local_port: 9090,
              remote_target: '127.0.0.1:9090',
              description: 'Port Reservation',
            },
            runtime: null,
            owner_available: true,
            host_name: null,
          },
        ],
        is_ready: true,
        load_error: null,
        last_updated_at_utc: 1700000000,
      };

      invokeMock.mockResolvedValueOnce(mockRawSnapshot);

      const snapshot = await listSavedPortForwards();
      expect(invokeMock).toHaveBeenCalledWith('list_saved_port_forwards');
      expect(snapshot.isReady).toBe(true);
      expect(snapshot.loadError).toBeNull();
      expect(snapshot.lastUpdatedAtUtc).toBe(1700000000);
      expect(snapshot.rules.length).toBe(2);

      const hostRule = snapshot.rules[0];
      expect(hostRule).toBeDefined();
      if (!hostRule) throw new Error('hostRule missing');
      expect(hostRule.definition.id).toBe('pf-host-1');
      expect(hostRule.definition.owner).toEqual({ kind: 'host', hostId: 'host-alpha' });
      expect(hostRule.definition.localPort).toBe(8080);
      expect(hostRule.runtime?.isTunnel).toBe(true);
      expect(hostRule.runtime?.sessionId).toBe('sess-100');
      expect(hostRule.runtime?.sessionGeneration).toBe(2);
      expect(hostRule.ownerAvailable).toBe(true);
      expect(hostRule.hostName).toBe('Production Server');

      const resRule = snapshot.rules[1];
      expect(resRule).toBeDefined();
      if (!resRule) throw new Error('resRule missing');
      expect(resRule.definition.id).toBe('pf-res-1');
      expect(resRule.definition.owner).toEqual({ kind: 'reservation' });
      expect(resRule.runtime).toBeNull();
      expect(resRule.hostName).toBeNull();
    });

    it('invokes exact reload_saved_port_forwards command', async () => {
      invokeMock.mockResolvedValueOnce({
        rules: [],
        is_ready: true,
        load_error: null,
        last_updated_at_utc: null,
      });

      const snapshot = await reloadSavedPortForwards();
      expect(invokeMock).toHaveBeenCalledWith('reload_saved_port_forwards');
      expect(snapshot.rules).toEqual([]);
      expect(snapshot.isReady).toBe(true);
    });

    it('rejects duplicate rule IDs in snapshot', () => {
      const duplicateSnapshot = {
        rules: [
          {
            definition: {
              id: 'pf-dup',
              owner: { kind: 'reservation' },
              forward_type: 'local',
              local_port: 8080,
              remote_target: '127.0.0.1:80',
              description: 'Rule A',
            },
            runtime: null,
            owner_available: true,
            host_name: null,
          },
          {
            definition: {
              id: 'pf-dup',
              owner: { kind: 'reservation' },
              forward_type: 'local',
              local_port: 8081,
              remote_target: '127.0.0.1:81',
              description: 'Rule B',
            },
            runtime: null,
            owner_available: true,
            host_name: null,
          },
        ],
        is_ready: true,
        load_error: null,
        last_updated_at_utc: null,
      };

      expect(() => parseNativeSnapshot(duplicateSnapshot)).toThrow('重复的规则 ID');
    });

    it('rejects reservation with host_id or invalid owner shape', () => {
      expect(() =>
        parseNativeDefinition({
          id: 'pf-invalid',
          owner: { kind: 'reservation', host_id: 'host-1' },
          forward_type: 'local',
          local_port: 8080,
          remote_target: '127.0.0.1:80',
          description: 'Invalid',
        })
      ).toThrow('端口保留配置不能包含主机标识');

      expect(() =>
        parseNativeDefinition({
          id: 'pf-invalid-owner',
          owner: { kind: 'unknown' },
          forward_type: 'local',
          local_port: 8080,
          remote_target: '127.0.0.1:80',
          description: 'Invalid',
        })
      ).toThrow('未知的所有者类型');
    });

    it('enforces runtime vs definition invariants: reservation must have empty session, 0 gen, no tunnel', () => {
      const resDef: SavedPortForwardDefinition = {
        id: 'pf-res-inv',
        owner: { kind: 'reservation' },
        forwardType: 'local',
        localPort: 9000,
        remoteTarget: '127.0.0.1:9000',
        description: 'Reservation',
      };

      // Invalid: reservation with session_id
      expect(() =>
        parseNativeRuntime(
          {
            id: 'pf-res-inv',
            forward_type: 'local',
            local_port: 9000,
            remote_target: '127.0.0.1:9000',
            description: 'Reservation',
            status: 'active',
            error_message: null,
            session_id: 'fake-session',
            session_generation: 0,
            is_tunnel: false,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
          },
          resDef
        )
      ).toThrow('端口保留的运行态必须具有空会话');

      // Invalid: reservation with is_tunnel = true
      expect(() =>
        parseNativeRuntime(
          {
            id: 'pf-res-inv',
            forward_type: 'local',
            local_port: 9000,
            remote_target: '127.0.0.1:9000',
            description: 'Reservation',
            status: 'active',
            error_message: null,
            session_id: '',
            session_generation: 0,
            is_tunnel: true,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
          },
          resDef
        )
      ).toThrow('is_tunnel 为 false');
    });

    it('enforces runtime vs definition invariants: host must have real session, positive gen, tunnel = true', () => {
      const hostDef: SavedPortForwardDefinition = {
        id: 'pf-host-inv',
        owner: { kind: 'host', hostId: 'host-1' },
        forwardType: 'local',
        localPort: 8080,
        remoteTarget: '127.0.0.1:80',
        description: 'Host Forward',
      };

      // Invalid: host with session_generation 0
      expect(() =>
        parseNativeRuntime(
          {
            id: 'pf-host-inv',
            forward_type: 'local',
            local_port: 8080,
            remote_target: '127.0.0.1:80',
            description: 'Host Forward',
            status: 'active',
            error_message: null,
            session_id: 'sess-1',
            session_generation: 0,
            is_tunnel: true,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
          },
          hostDef
        )
      ).toThrow('正数 generation');

      // Invalid: host with is_tunnel = false
      expect(() =>
        parseNativeRuntime(
          {
            id: 'pf-host-inv',
            forward_type: 'local',
            local_port: 8080,
            remote_target: '127.0.0.1:80',
            description: 'Host Forward',
            status: 'active',
            error_message: null,
            session_id: 'sess-1',
            session_generation: 1,
            is_tunnel: false,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
          },
          hostDef
        )
      ).toThrow('is_tunnel 为 true');
    });

    it('enforces runtime identity matches definition id', () => {
      const hostDef: SavedPortForwardDefinition = {
        id: 'pf-def-id',
        owner: { kind: 'host', hostId: 'host-1' },
        forwardType: 'local',
        localPort: 8080,
        remoteTarget: '127.0.0.1:80',
        description: 'Host Forward',
      };

      expect(() =>
        parseNativeRuntime(
          {
            id: 'pf-mismatched-runtime-id',
            forward_type: 'local',
            local_port: 8080,
            remote_target: '127.0.0.1:80',
            description: 'Host Forward',
            status: 'active',
            session_id: 'sess-1',
            session_generation: 1,
            is_tunnel: true,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
          },
          hostDef
        )
      ).toThrow('不匹配');
    });
  });

  it('accepts a pending remote listener without reporting an active tunnel', () => {
    const definition: SavedPortForwardDefinition = {
      id: 'pf-remote-pending',
      owner: { kind: 'host', hostId: 'host-1' },
      forwardType: 'remote',
      localPort: 8080,
      remoteTarget: '127.0.0.1:80',
      description: 'Pending Remote Forward',
    };
    const pending = {
      id: definition.id,
      forward_type: 'remote',
      local_port: definition.localPort,
      remote_target: definition.remoteTarget,
      description: definition.description,
      status: 'starting',
      error_message: null,
      session_id: 'sess-1',
      session_generation: 1,
      is_tunnel: false,
      active_connections: 0,
      total_connections: 0,
      bytes_sent: 0,
      bytes_received: 0,
    };
    expect(parseNativeRuntime(pending, definition)).toMatchObject({ status: 'starting', isTunnel: false });
    expect(() => parseNativeRuntime({ ...pending, is_tunnel: true }, definition)).toThrow('is_tunnel 为 false');
  });

  describe('savePortForwardDefinition', () => {
    it('sends strictly configuration fields with exact snake_case and no runtime/session/credential fields', async () => {
      const defToSave: SavedPortForwardDefinition = {
        id: 'pf-save-1',
        owner: { kind: 'host', hostId: 'node-01' },
        forwardType: 'local',
        localPort: 3000,
        remoteTarget: '127.0.0.1:3000',
        description: 'Node Dev Server',
      };

      invokeMock.mockResolvedValueOnce({
        id: 'pf-save-1',
        owner: { kind: 'host', host_id: 'node-01' },
        forward_type: 'local',
        local_port: 3000,
        remote_target: '127.0.0.1:3000',
        description: 'Node Dev Server',
      });

      const result = await savePortForwardDefinition(defToSave);

      expect(invokeMock).toHaveBeenCalledWith('save_port_forward_definition', {
        definition: {
          id: 'pf-save-1',
          owner: { kind: 'host', host_id: 'node-01' },
          forward_type: 'local',
          local_port: 3000,
          remote_target: '127.0.0.1:3000',
          description: 'Node Dev Server',
        },
      });

      // Verify no runtime or session fields leaked into payload
      expect(invokeMock.mock.calls.length).toBeGreaterThan(0);
      const firstCall = invokeMock.mock.calls[0];
      expect(firstCall).toBeDefined();
      if (!firstCall) throw new Error('firstCall missing');
      const passedDef = firstCall[1].definition;
      expect(passedDef).not.toHaveProperty('session_id');
      expect(passedDef).not.toHaveProperty('session_generation');
      expect(passedDef).not.toHaveProperty('is_tunnel');
      expect(passedDef).not.toHaveProperty('status');
      expect(passedDef).not.toHaveProperty('password');
      expect(passedDef).not.toHaveProperty('private_key');

      expect(result.id).toBe('pf-save-1');
      expect(result.owner).toEqual({ kind: 'host', hostId: 'node-01' });
    });

    it('rejects invalid local port or empty target before IPC invoke', async () => {
      await expect(
        savePortForwardDefinition({
          id: '',
          owner: { kind: 'reservation' },
          forwardType: 'local',
          localPort: 0,
          remoteTarget: '127.0.0.1:80',
          description: '',
        })
      ).rejects.toThrow('监听端口');

      await expect(
        savePortForwardDefinition({
          id: '',
          owner: { kind: 'reservation' },
          forwardType: 'local',
          localPort: 8080,
          remoteTarget: '   ',
          description: '',
        })
      ).rejects.toThrow('远端目标不能为空');

      expect(invokeMock).not.toHaveBeenCalled();
    });
  });

  describe('startSavedPortForward', () => {
    it('sends correct null context for reservation start', async () => {
      const resDef: SavedPortForwardDefinition = {
        id: 'pf-res-start',
        owner: { kind: 'reservation' },
        forwardType: 'local',
        localPort: 8085,
        remoteTarget: '127.0.0.1:8085',
        description: 'Reservation Start',
      };

      invokeMock.mockResolvedValueOnce({
        id: 'pf-res-start',
        forward_type: 'local',
        local_port: 8085,
        remote_target: '127.0.0.1:8085',
        description: 'Reservation Start',
        status: 'active',
        error_message: null,
        session_id: '',
        session_generation: 0,
        is_tunnel: false,
        active_connections: 0,
        total_connections: 0,
        bytes_sent: 0,
        bytes_received: 0,
      });

      const runtime = await startSavedPortForward({ ruleId: 'pf-res-start' }, resDef);

      expect(invokeMock).toHaveBeenCalledWith('start_saved_port_forward', {
        req: {
          rule_id: 'pf-res-start',
          session_id: null,
          session_generation: null,
        },
      });

      expect(runtime.isTunnel).toBe(false);
      expect(runtime.sessionId).toBe('');
      expect(runtime.sessionGeneration).toBe(0);
    });

    it('refuses to start reservation if session context is accidentally provided', async () => {
      const resDef: SavedPortForwardDefinition = {
        id: 'pf-res-start',
        owner: { kind: 'reservation' },
        forwardType: 'local',
        localPort: 8085,
        remoteTarget: '127.0.0.1:8085',
        description: 'Reservation Start',
      };

      await expect(
        startSavedPortForward(
          { ruleId: 'pf-res-start', sessionId: 'sess-invalid', sessionGeneration: 1 },
          resDef
        )
      ).rejects.toThrow('端口保留启动不能指定');

      expect(invokeMock).not.toHaveBeenCalled();
    });

    it('sends exact host session and positive generation for host start', async () => {
      const hostDef: SavedPortForwardDefinition = {
        id: 'pf-host-start',
        owner: { kind: 'host', hostId: 'host-gamma' },
        forwardType: 'local',
        localPort: 5432,
        remoteTarget: '127.0.0.1:5432',
        description: 'Postgres Tunnel',
      };

      invokeMock.mockResolvedValueOnce({
        id: 'pf-host-start',
        forward_type: 'local',
        local_port: 5432,
        remote_target: '127.0.0.1:5432',
        description: 'Postgres Tunnel',
        status: 'active',
        error_message: null,
        session_id: 'sess-gamma-1',
        session_generation: 3,
        is_tunnel: true,
        active_connections: 1,
        total_connections: 2,
        bytes_sent: 500,
        bytes_received: 1000,
      });

      const runtime = await startSavedPortForward(
        {
          ruleId: 'pf-host-start',
          sessionId: 'sess-gamma-1',
          sessionGeneration: 3,
        },
        hostDef
      );

      expect(invokeMock).toHaveBeenCalledWith('start_saved_port_forward', {
        req: {
          rule_id: 'pf-host-start',
          session_id: 'sess-gamma-1',
          session_generation: 3,
        },
      });

      expect(runtime.isTunnel).toBe(true);
      expect(runtime.sessionId).toBe('sess-gamma-1');
      expect(runtime.sessionGeneration).toBe(3);
    });

    it('refuses host start when session_id is missing or generation <= 0', async () => {
      const hostDef: SavedPortForwardDefinition = {
        id: 'pf-host-start',
        owner: { kind: 'host', hostId: 'host-gamma' },
        forwardType: 'local',
        localPort: 5432,
        remoteTarget: '127.0.0.1:5432',
        description: 'Postgres Tunnel',
      };

      await expect(
        startSavedPortForward(
          { ruleId: 'pf-host-start', sessionId: '', sessionGeneration: 3 },
          hostDef
        )
      ).rejects.toThrow('sessionId');

      await expect(
        startSavedPortForward(
          { ruleId: 'pf-host-start', sessionId: 'sess-1', sessionGeneration: 0 },
          hostDef
        )
      ).rejects.toThrow('sessionGeneration');

      expect(invokeMock).not.toHaveBeenCalled();
    });
  });

  describe('stopSavedPortForward & deleteSavedPortForward', () => {
    it('calls stop_saved_port_forward with camelCase ruleId argument', async () => {
      invokeMock.mockResolvedValueOnce(true);

      const stopped = await stopSavedPortForward('pf-stop-1');
      expect(invokeMock).toHaveBeenCalledWith('stop_saved_port_forward', {
        ruleId: 'pf-stop-1',
      });
      expect(stopped).toBe(true);
    });

    it('calls delete_saved_port_forward with camelCase ruleId argument', async () => {
      invokeMock.mockResolvedValueOnce(true);

      const deleted = await deleteSavedPortForward('pf-del-1');
      expect(invokeMock).toHaveBeenCalledWith('delete_saved_port_forward', {
        ruleId: 'pf-del-1',
      });
      expect(deleted).toBe(true);
    });

    it('rejects empty ruleId before invoke', async () => {
      await expect(stopSavedPortForward('   ')).rejects.toThrow('ruleId');
      await expect(deleteSavedPortForward('')).rejects.toThrow('ruleId');
      expect(invokeMock).not.toHaveBeenCalled();
    });
  });
});
