//! Trust boundary types matching Rust security domain.

export type HostId = string;
export type SessionId = string;
export type ProposalId = string;
export type PolicyRevision = number;

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface OperationCapability {
  type: string;
  details?: Record<string, string>;
}

export interface OperationProposal {
  id: ProposalId;
  originType: 'ai_suggestion' | 'user_manual';
  hostId: HostId;
  sessionId: SessionId;
  policyRevision: PolicyRevision;
  capability: string;
  displaySummary: string;
  exactCommand: string;
  riskLevel: RiskLevel;
  createdAtUtc: number;
  expiresAtUtc: number;
  digest: string;
}

export interface DemoEvaluationResult {
  proposalId: string;
  digest: string;
  hostId: string;
  sessionId: string;
  capability: string;
  command: string;
  riskLevel: RiskLevel;
  permitted: boolean;
  reason: string;
  policyMode: string;
  expiresAtUtc: number;
  previewOnly?: boolean;
  nativeBrokerVerified?: boolean;
}

export interface ProposalReviewResult {
  proposalId: string;
  digest: string;
  hostId: string;
  sessionId: string;
  sessionGeneration: number;
  capability: string;
  command: string;
  displaySummary: string;
  riskLevel: RiskLevel;
  permitted: boolean;
  reason: string;
  policyMode: string;
  isDemo: boolean;
  expiresAtUtc: number;
  isExpired: boolean;
}

export interface DemoApprovalResult {
  success: boolean;
  message: string;
  demoOnly: boolean;
  auditRecorded: boolean;
  nativeBrokerVerified: boolean;
  sftpSaveResult?: SftpTextSaveResult;
}

export interface SftpTextSaveResult {
  status: 'confirmed' | 'conflict' | 'refused' | 'failed' | 'uncertain';
  hostId: string;
  sessionId: string;
  generation: number;
  path: string;
  reconnectRequired: boolean;
  rereadRequired: boolean;
  temporaryPath: string | null;
}

export interface SecurityPolicySummary {
  revision: number;
  mode: string;
  modeDescription: string;
  allowGenericShellAutoExec: boolean;
  allowedCapabilities: string[];
  maxProposalValiditySecs: number;
  requireHumanConfirmation: boolean;
  allowCrossHostOperations: boolean;
}

export interface RedactionResult {
  cleanText: string;
  redactionCount: number;
  redactedPatternTypes: string[];
  truncated: boolean;
  originalByteSize: number;
  cleanByteSize: number;
  fileExcluded: boolean;
  exclusionReason?: string;
}
