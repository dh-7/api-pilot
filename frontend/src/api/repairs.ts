import { getJson, postJson } from './client';
import type {
  AiGenerationJobRead,
  CaseRevisionRead,
  RepairProposalRead,
  RollbackCaseResponse,
} from './types';

export const createRepairProposal = (
  crid: number,
  payload: { llm_config_id?: number | null } = {},
) =>
  postJson<RepairProposalRead>(`/api/v1/case-results/${crid}/repair-proposals`, payload, {
    timeout: 120000,
  });

export const createRepairProposalAsync = (
  crid: number,
  payload: { llm_config_id?: number | null } = {},
) => postJson<AiGenerationJobRead>(`/api/v1/case-results/${crid}/repair-proposals/async`, payload);

export const listCaseRepairProposals = (cid: number) =>
  getJson<RepairProposalRead[]>(`/api/v1/cases/${cid}/repair-proposals`);

export const verifyRepairProposal = (
  pid: number,
  payload: {
    env_id: number;
    override_vars?: Record<string, unknown>;
    replay_prerequisites?: boolean;
  },
) =>
  postJson<RepairProposalRead>(`/api/v1/repair-proposals/${pid}/verify`, payload, {
    timeout: 120000,
  });

export const applyRepairProposal = (
  pid: number,
  payload: {
    force?: boolean;
    operator?: string;
    note?: string;
    acknowledge_high_risk?: boolean;
  } = {},
) => postJson<RepairProposalRead>(`/api/v1/repair-proposals/${pid}/apply`, payload);

export const rejectRepairProposal = (
  pid: number,
  payload: { reason?: string; operator?: string } = {},
) => postJson<RepairProposalRead>(`/api/v1/repair-proposals/${pid}/reject`, payload);

export const listCaseRevisions = (cid: number) =>
  getJson<CaseRevisionRead[]>(`/api/v1/cases/${cid}/revisions`);

export const rollbackCaseToVersion = (
  cid: number,
  version: number,
  payload: { acknowledge_high_risk?: boolean } = {},
) =>
  postJson<RollbackCaseResponse>(
    `/api/v1/cases/${cid}/rollback/${version}`,
    payload,
  );
