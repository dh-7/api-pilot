import axios, { type AxiosError } from 'axios';
import { appendSsrfGuidance } from '@/utils/ssrfHint';

export const AUTH_TOKEN_STORAGE_KEY = 'apipilot_access_token';

let unauthorizedHandling = false;

export function resetUnauthorizedGuard(): void {
  unauthorizedHandling = false;
}

export function isUnauthorizedGuardLocked(): boolean {
  return unauthorizedHandling;
}

export class ApiClientError extends Error {
  status: number;
  detail: string;

  constructor(message: string, status = 0) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.detail = message;
  }
}

interface FastAPIErrorPayload {
  detail?: string | Array<{ msg?: string; loc?: Array<string | number> }>;
}

export function extractApiErrorMessage(error: unknown): string {
  if (error instanceof ApiClientError) {
    return appendSsrfGuidance(error.detail);
  }
  if (axios.isAxiosError(error)) {
    const axiosErr = error as AxiosError<FastAPIErrorPayload>;
    const detail = axiosErr.response?.data?.detail;
    if (typeof detail === 'string' && detail.trim()) {
      return appendSsrfGuidance(detail);
    }
    if (Array.isArray(detail) && detail.length > 0) {
      return appendSsrfGuidance(
        detail
          .map((item) => {
            const path = item.loc ? item.loc.join('.') : '';
            return path ? `${path}: ${item.msg ?? 'Validation error'}` : (item.msg ?? 'Validation error');
          })
          .join('; '),
      );
    }
    if (axiosErr.message) {
      return appendSsrfGuidance(axiosErr.message);
    }
  }
  if (error instanceof Error) {
    return appendSsrfGuidance(error.message);
  }
  return '请求发生未知错误';
}

export function parseTotalCountHeader(headers: unknown, fallbackCount: number): number {
  if (headers && typeof headers === 'object') {
    const raw =
      (headers as Record<string, unknown>)['x-total-count'] ??
      (headers as Record<string, unknown>)['X-Total-Count'];
    if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) {
      return Math.trunc(raw);
    }
    if (typeof raw === 'string' && raw.trim()) {
      const parsed = Number(raw.trim());
      if (Number.isFinite(parsed) && parsed >= 0) {
        return Math.trunc(parsed);
      }
    }
  }
  return Math.max(0, fallbackCount);
}

export const apiClient = axios.create({
  baseURL: '',
  timeout: 30000,
});

apiClient.interceptors.request.use((config) => {
  if (typeof window !== 'undefined') {
    const token = window.localStorage.getItem(AUTH_TOKEN_STORAGE_KEY);
    if (token && !config.headers.Authorization) {
      config.headers.Authorization = `Bearer ${token}`;
      unauthorizedHandling = false;
    }
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error: unknown) => {
    const status = axios.isAxiosError(error) ? (error.response?.status ?? 0) : 0;
    const reqUrl = axios.isAxiosError(error) ? (error.config?.url ?? '') : '';
    if (
      status === 401 &&
      typeof window !== 'undefined' &&
      !reqUrl.includes('/api/v1/auth/login') &&
      !reqUrl.includes('/api/v1/auth/status') &&
      !reqUrl.includes('/api/v1/auth/logout') &&
      !reqUrl.includes('/api/v1/auth/oidc/exchange') &&
      !unauthorizedHandling
    ) {
      unauthorizedHandling = true;
      window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
      window.dispatchEvent(new CustomEvent('apipilot:unauthorized'));
    }
    const message = extractApiErrorMessage(error);
    return Promise.reject(new ApiClientError(message, status));
  },
);