/**
 * Demo fixtures.
 *
 * These exist so the browser preview and an explicitly requested demo session have
 * something to show. They are a **separate data domain**: nothing here may be
 * injected into a real host, session or conversation.
 *
 * The demo dataset is deliberately minimal — a single host. A larger fixture fleet
 * is actively harmful: it makes an empty workspace look populated, and it is
 * impossible for the user to tell invented infrastructure from their own.
 */
import type { HostItem, SftpFileItem, AiChatMessage, AiProviderConfig } from '../types/workspace';

/** The single demo host. */
export const DEMO_HOSTS: HostItem[] = [
  {
    id: 'web-prod-01',
    name: 'web-prod-01',
    host: '10.0.1.12',
    port: 22,
    protocol: 'SSH',
    os: 'Ubuntu 22.04',
    latencyMs: 24,
    group: '生产环境',
    isFavorite: true,
    status: 'online',
    isDemo: true,
  },
];

/** The single demo directory listing. */
export const DEMO_SFTP_FILES: SftpFileItem[] = [
  {
    name: 'readme.txt',
    isDirectory: false,
    size: '1.2 KB',
    permissions: 'rw-r--r--',
    modifiedAt: '2024-05-14 09:12',
  },
];

/**
 * One demo exchange, so the assistant has something to render in demo mode.
 *
 * Only a single exchange is kept: a demo conversation must not look like a real
 * diagnostic history that the user might mistake for their own.
 */
export const DEMO_AI_MESSAGES: AiChatMessage[] = [
  {
    id: 'msg-1',
    role: 'user',
    content: '帮我排查这台服务器的 502 错误',
  },
  {
    id: 'msg-2',
    role: 'assistant',
    content: '已定位: 上游应用未启动\nnginx 正常运行, 但 app 服务处于 inactive, 3000 端口连接失败。',
    checklist: [
      { text: '读取服务状态与错误日志', completed: true },
      { text: '关联上游端口与应用服务', completed: true },
      { text: '等待确认修复', completed: false },
    ],
    evidence: ['nginx -> active', 'app -> inactive'],
    proposedOperation: {
      hostId: 'web-prod-01',
      capabilityType: 'service_control',
      target: 'app',
      action: 'start',
      command: 'sudo systemctl start app',
      summary: '启动服务后检查健康接口。',
      risk: 'high',
      requiresConfirmation: true,
    },
  },
];

/**
 * Fixed provider catalog for the browser preview.
 *
 * This is not demo *data*: these are the providers the product actually supports,
 * with their real official endpoints. A real build reads the same list from the
 * native settings store; the browser preview needs a local copy.
 */
export const DEMO_AI_PROVIDERS: AiProviderConfig[] = [
  { id: 'deepseek', name: 'DeepSeek', protocol: 'DeepSeek 官方', baseUrl: 'https://api.deepseek.com', model: 'deepseek-chat', keyMasked: '', status: 'unconfigured', isDefault: true },
  { id: 'openai', name: 'OpenAI', protocol: 'OpenAI 官方', baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o', keyMasked: '', status: 'unconfigured', isDefault: false },
  { id: 'anthropic', name: 'Anthropic', protocol: 'Anthropic', baseUrl: 'https://api.anthropic.com', model: 'claude-3-5-sonnet-20241022', keyMasked: '', status: 'unconfigured', isDefault: false },
  { id: 'gemini', name: 'Google Gemini', protocol: 'Gemini', baseUrl: 'https://generativelanguage.googleapis.com', model: 'gemini-1.5-pro', keyMasked: '', status: 'unconfigured', isDefault: false },
  { id: 'qwen', name: '通义千问', protocol: 'DashScope', baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-plus', keyMasked: '', status: 'unconfigured', isDefault: false },
  { id: 'zhipu', name: '智谱 GLM', protocol: 'ZhipuAI', baseUrl: 'https://open.bigmodel.cn/api/paas/v4', model: 'glm-4', keyMasked: '', status: 'unconfigured', isDefault: false },
  { id: 'kimi', name: '月之暗面 Kimi', protocol: 'Moonshot', baseUrl: 'https://api.moonshot.cn/v1', model: 'moonshot-v1-8k', keyMasked: '', status: 'unconfigured', isDefault: false },
  { id: 'ollama', name: 'Ollama', protocol: 'Ollama 本地', baseUrl: 'http://localhost:11434', model: 'llama3', keyMasked: '本地无需密钥', status: 'ready', isDefault: false },
];
