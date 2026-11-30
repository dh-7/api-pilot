import { apiClient } from './client';
import type {
  CaseRevisionRead,
  RepairProposalRead,
  RollbackCaseResponse,
} from './types';

export async function createRepairProposal(
  crid: number,
  payload: { llm_config_id?: number | null } = {},
): Promise<RepairProposalRead> {
  const { data } = await apiClient.post<RepairProposalRead>(
    `/api/v1/case-results/${crid}/repair-proposals`,
    payload,
    { timeout: 120000 },
  );
  return data;
}

export async function listCaseRepairProposals(cid: number): Promise<RepairProposalRead[]> {
  const { data } = await apiClient.get<RepairProposalRead[]>(
    `/api/v1/cases/${cid}/repair-proposals`,
  );
  return data;
}

export async function verifyRepairProposal(
  pid: number,
  payload: {
    env_id: number;
    override_vars?: Record<string, unknown>;
    replay_prerequisites?: boolean;
  },
): Promise<RepairProposalRead> {
  const { data } = await apiClient.post<RepairProposalRead>(
    `/api/v1/repair-proposals/${pid}/verify`,
    payload,
    { timeout: 120000 },
  );
  return data;
}

export async function applyRepairProposal(
  pid: number,
  payload: { force?: boolean; operator?: string; note?: string } = {},
): Promise<RepairProposalRead> {
  const { data } = await apiClient.post<RepairProposalRead>(
    `/api/v1/repair-proposals/${pid}/apply`,
    payload,
  );
  return data;
}

export async function rejectRepairProposal(
  pid: number,
  payload: { reason?: string; operator?: string } = {},
): Promise<RepairProposalRead> {
  const { data } = await apiClient.post<RepairProposalRead>(
    `/api/v1/repair-proposals/${pid}/reject`,
    payload,
  );
  return data;
}

export async function listCaseRevisions(cid: number): Promise<CaseRevisionRead[]> {
  const { data } = await apiClient.get<CaseRevisionRead[]>(`/api/v1/cases/${cid}/revisions`);
  return data;
}

export async function rollbackCaseToVersion(
  cid: number,
  version: number,
): Promise<RollbackCaseResponse> {
  const { data } = await apiClient.post<RollbackCaseResponse>(
    `/api/v1/cases/${cid}/rollback/${version}`,
  );
  return data;
}
