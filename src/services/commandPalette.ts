export interface PaletteHost {
  id: string;
  name: string;
  host: string;
  port: number;
  protocol: string;
  group: string;
}

export type PaletteAction =
  | { type: 'select-host'; hostId: string }
  | { type: 'toggle-panel'; panel: 'hosts' | 'sftp' | 'ai' | 'logs' }
  | { type: 'focus-ai-search' };

export interface PaletteItem {
  id: string;
  group: '主机' | '工作区';
  label: string;
  detail: string;
  keywords: string;
  action: PaletteAction;
}

export interface PaletteModelInput {
  hosts: readonly PaletteHost[];
  activeHostId: string | null;
  hostPanelVisible: boolean;
  sftpPanelVisible: boolean;
  sftpEditorOpen?: boolean;
  aiPanelVisible: boolean;
  demoLogAvailable: boolean;
  demoLogVisible: boolean;
}

function panelItem(
  id: string,
  visible: boolean,
  showLabel: string,
  hideLabel: string,
  detail: string,
  panel: 'hosts' | 'sftp' | 'ai' | 'logs',
): PaletteItem {
  return {
    id,
    group: '工作区',
    label: visible ? hideLabel : showLabel,
    detail,
    keywords: `${showLabel} ${hideLabel}`,
    action: { type: 'toggle-panel', panel },
  };
}

export function buildCommandPaletteItems(input: PaletteModelInput): PaletteItem[] {
  const hosts: PaletteItem[] = [];
  for (const host of input.hosts) {
    const id = host.id.trim();
    if (!id) continue;
    const current = id === input.activeHostId;
    hosts.push({
      id: `host:${id}`,
      group: '主机',
      label: host.name || host.host || id,
      detail: `${host.protocol} ${host.host}:${host.port} · ${host.group || '未分组'}${current ? ' · 当前' : ''}`,
      keywords: `${host.name} ${host.host} ${host.protocol} ${host.group}`,
      action: { type: 'select-host', hostId: id },
    });
  }

  const workspace: PaletteItem[] = [
    panelItem(
      'panel:hosts',
      input.hostPanelVisible,
      '显示主机列表',
      '隐藏主机列表',
      '只改变本机布局，不连接主机',
      'hosts',
    ),
    panelItem(
      'panel:sftp',
      input.sftpPanelVisible,
      input.sftpEditorOpen ? '取消隐藏 SFTP 与主机工具' : '显示 SFTP 与主机工具',
      input.sftpEditorOpen ? '关闭编辑器后隐藏 SFTP 与主机工具' : '隐藏 SFTP 与主机工具',
      input.sftpEditorOpen ? '不关闭当前文件，保留未保存的修改' : '只打开或收起面板',
      'sftp',
    ),
    panelItem(
      'panel:ai',
      input.aiPanelVisible,
      '显示 AI 助手',
      '隐藏 AI 助手',
      '只打开或收起面板',
      'ai',
    ),
  ];

  if (!input.sftpEditorOpen) {
    workspace.push({
      id: 'focus:ai-search',
      group: '工作区',
      label: '聚焦 AI 提问框',
      detail: '光标进入顶栏提问框，不会发送内容',
      keywords: 'AI 提问 Ctrl K',
      action: { type: 'focus-ai-search' },
    });
  }

  if (input.demoLogAvailable) {
    workspace.push(
      panelItem(
        'panel:logs',
        input.demoLogVisible,
        '显示日志分屏',
        '隐藏日志分屏',
        '仅演示主机的本地日志分屏',
        'logs',
      ),
    );
  }

  return [...hosts, ...workspace];
}

export function filterPaletteItems(items: readonly PaletteItem[], query: string): PaletteItem[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return [...items];
  return items.filter((item) =>
    `${item.label} ${item.detail} ${item.keywords}`.toLowerCase().includes(needle),
  );
}
