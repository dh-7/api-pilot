import axios, { type AxiosError } from 'axios';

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
    return error.detail;
  }
  if (axios.isAxiosError(error)) {
    const axiosErr = error as AxiosError<FastAPIErrorPayload>;
    const detail = axiosErr.response?.data?.detail;
    if (typeof detail === 'string' && detail.trim()) {
      return detail;
    }
    if (Array.isArray(detail) && detail.length > 0) {
      return detail
        .map((item) => {
          const path = item.loc ? item.loc.join('.') : '';
          return path ? `${path}: ${item.msg ?? 'Validation error'}` : (item.msg ?? 'Validation error');
        })
        .join('; ');
    }
    if (axiosErr.message) {
      return axiosErr.message;
    }
  }
  if (error instanceof Error) {
    return error.message;
  }
  return '请求发生未知错误';
}

export const apiClient = axios.create({
  baseURL: '',
  timeout: 30000,
});

// Reserved interceptor hook for future Phase 3 auth token injection.
apiClient.interceptors.request.use((config) => {
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error: unknown) => {
    const status = axios.isAxiosError(error) ? (error.response?.status ?? 0) : 0;
    const message = extractApiErrorMessage(error);
    return Promise.reject(new ApiClientError(message, status));
  },
);
