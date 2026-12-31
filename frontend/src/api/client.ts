import axios, {
  type AxiosError,
  type AxiosRequestConfig,
  type InternalAxiosRequestConfig,
} from 'axios';
import { appendSsrfGuidance } from '@/utils/ssrfHint';
import { safeGetItem, safeRemoveItem } from '@/utils/safeStorage';
import type { PaginatedResult } from './types';

export const AUTH_TOKEN_STORAGE_KEY = 'apipilot_access_token';

type TokenAnnotatedRequestConfig = InternalAxiosRequestConfig & { _sentAuthToken?: string };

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
  readonly data?: unknown;

  constructor(message: string, status = 0, data?: unknown) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.detail = message;
    this.data = data;
  }
}

interface FastAPIErrorPayload {
  detail?:
    | string
    | Array<{ msg?: string; loc?: Array<string | number> }>
    | Record<string, unknown>;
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
    if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
      const msg = detail.message;
      if (typeof msg === 'string' && msg.trim()) {
        return appendSsrfGuidance(msg);
      }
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
  const token = safeGetItem('local', AUTH_TOKEN_STORAGE_KEY);
  if (token && !config.headers.Authorization) {
    config.headers.Authorization = `Bearer ${token}`;
    // 记录本次请求实际携带的 token，供 401 拦截器识别迟到的旧会话响应
    (config as TokenAnnotatedRequestConfig)._sentAuthToken = token;
    unauthorizedHandling = false;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error: unknown) => {
    const status = axios.isAxiosError(error) ? (error.response?.status ?? 0) : 0;
    const reqUrl = axios.isAxiosError(error) ? (error.config?.url ?? '') : '';
    const sentToken = axios.isAxiosError(error)
      ? (error.config as TokenAnnotatedRequestConfig | undefined)?._sentAuthToken
      : undefined;
    const storedToken = safeGetItem('local', AUTH_TOKEN_STORAGE_KEY);
    // 旧 token 发出的请求迟到返回 401 时不得误清当前新会话或触发全局登出
    const isStaleSessionToken = Boolean(sentToken) && sentToken !== storedToken;
    if (
      status === 401 &&
      typeof window !== 'undefined' &&
      !isStaleSessionToken &&
      !reqUrl.includes('/api/v1/auth/login') &&
      !reqUrl.includes('/api/v1/auth/status') &&
      !reqUrl.includes('/api/v1/auth/logout') &&
      !reqUrl.includes('/api/v1/auth/oidc/exchange') &&
      !unauthorizedHandling
    ) {
      unauthorizedHandling = true;
      safeRemoveItem('local', AUTH_TOKEN_STORAGE_KEY);
      window.dispatchEvent(new CustomEvent('apipilot:unauthorized'));
    }
    const rawDetail = axios.isAxiosError(error)
      ? (error.response?.data as FastAPIErrorPayload | undefined)?.detail
      : undefined;
    const message = extractApiErrorMessage(error);
    return Promise.reject(new ApiClientError(message, status, rawDetail));
  },
);

export const getJson = <T>(url: string, config?: AxiosRequestConfig): Promise<T> =>
  (config === undefined ? apiClient.get<T>(url) : apiClient.get<T>(url, config)).then((r) => r.data);

export const postJson = <T>(url: string, body?: unknown, config?: AxiosRequestConfig): Promise<T> =>
  (config === undefined
    ? body === undefined
      ? apiClient.post<T>(url)
      : apiClient.post<T>(url, body)
    : apiClient.post<T>(url, body, config)
  ).then((r) => r.data);

export const putJson = <T>(url: string, body?: unknown, config?: AxiosRequestConfig): Promise<T> =>
  (config === undefined ? apiClient.put<T>(url, body) : apiClient.put<T>(url, body, config)).then(
    (r) => r.data,
  );

export const deleteJson = <T>(url: string, config?: AxiosRequestConfig): Promise<T> =>
  (config === undefined ? apiClient.delete<T>(url) : apiClient.delete<T>(url, config)).then(
    (r) => r.data,
  );

export const postUpload = <T>(
  url: string,
  file: File,
  config?: AxiosRequestConfig,
  fieldName = 'file',
): Promise<T> => {
  const formData = new FormData();
  formData.append(fieldName, file);
  return postJson<T>(url, formData, config);
};

export async function getPaged<T>(
  url: string,
  params?: Record<string, unknown>,
): Promise<PaginatedResult<T>> {
  const resp = await apiClient.get<T[]>(url, { params });
  return { items: resp.data, total: parseTotalCountHeader(resp.headers, resp.data.length) };
}