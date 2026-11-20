import type { AiProviderConfig, AppSettings, GenerationParams } from '../types/workspace';

export type AiConfigMutationType =
  | 'provider_saved'
  | 'provider_deleted'
  | 'settings_saved'
  | 'config_imported';

export interface AiConfigMutationEvent {
  type: AiConfigMutationType;
  revision: number;
  providerId?: string;
  credentialUpdated?: boolean;
}

export interface InflightConfigSnapshot {
  providerId: string;
  protocol?: string;
  baseUrl?: string;
  model: string;
  timeoutSecs: number;
  generation: GenerationParams;
  credentialRevision: number;
}

/**
 * Resolves the effective AI provider based on backend authoritative rules:
 * 1. If exactly one provider has `isDefault: true`, that provider is preferred.
 * 2. Otherwise (flags absent or ambiguous with multiple `isDefault: true`):
 *    - Use `appSettings.defaultAiProviderId` if it matches an existing provider.
 *    - Otherwise fallback to the first provider in the provider list.
 * 3. If the list is empty, return null.
 */
export function resolveEffectiveAiProvider(
  providers: AiProviderConfig[],
  appSettings: AppSettings | null
): AiProviderConfig | null {
  if (!providers || providers.length === 0) return null;

  const defaultFlags = providers.filter((p) => p.isDefault);
  if (defaultFlags.length === 1) {
    return defaultFlags[0]!;
  }

  const settingsId = appSettings?.defaultAiProviderId?.trim();
  if (settingsId) {
    const found = providers.find((p) => p.id === settingsId);
    if (found) return found;
  }

  return providers[0] ?? null;
}

/**
 * Captures a safe snapshot of the configuration used for an in-flight generation request.
 * Contains only non-sensitive metadata (provider ID, transport protocol, endpoint baseUrl,
 * model, timeout, generation parameters, and credential change revision counter).
 * Never captures secret API keys, passwords, or hashes of secrets.
 */
export function captureEffectiveConfigSnapshot(
  provider: AiProviderConfig,
  credentialRevision: number
): InflightConfigSnapshot {
  return {
    providerId: provider.id,
    protocol: provider.protocol ?? '',
    baseUrl: provider.baseUrl ?? '',
    model: (provider.model ?? 'default').trim(),
    timeoutSecs: provider.timeoutSecs ?? 30,
    generation: {
      temperature: provider.generation?.temperature ?? 0.3,
      maxTokens: provider.generation?.maxTokens ?? 2048,
      stream: provider.generation?.stream ?? true,
      maxRetries: provider.generation?.maxRetries ?? 0,
    },
    credentialRevision,
  };
}

/**
 * Compares an in-flight generation request's configuration snapshot with the newly reloaded
 * effective configuration.
 *
 * Returns true if and only if:
 * - Active provider identity changed
 * - Protocol or baseUrl changed
 * - Model changed
 * - Timeout changed
 * - Any generation parameters (temperature, maxTokens, stream, maxRetries) changed
 * - Credential revision for the active provider changed
 *
 * Returns false when:
 * - An unrelated provider was modified or deleted
 * - Preferences were saved with unchanged effective AI settings
 * - Modal closed without saving
 */
export function hasEffectiveConfigChanged(
  snapshot: InflightConfigSnapshot,
  currentProvider: AiProviderConfig | null,
  currentCredentialRevision: number
): boolean {
  if (!currentProvider) return true;
  if (currentProvider.id !== snapshot.providerId) return true;
  if (snapshot.protocol !== undefined && (currentProvider.protocol ?? '') !== snapshot.protocol) return true;
  if (snapshot.baseUrl !== undefined && (currentProvider.baseUrl ?? '') !== snapshot.baseUrl) return true;
  if ((currentProvider.model ?? 'default').trim() !== snapshot.model) return true;
  if ((currentProvider.timeoutSecs ?? 30) !== snapshot.timeoutSecs) return true;

  const currentGen = currentProvider.generation;
  if ((currentGen?.temperature ?? 0.3) !== snapshot.generation.temperature) return true;
  if ((currentGen?.maxTokens ?? 2048) !== snapshot.generation.maxTokens) return true;
  if ((currentGen?.stream ?? true) !== snapshot.generation.stream) return true;
  if ((currentGen?.maxRetries ?? 0) !== snapshot.generation.maxRetries) return true;

  if (currentCredentialRevision !== snapshot.credentialRevision) return true;

  return false;
}
