import { ref } from 'vue';
import { ApiClientError } from '@/api/client';

export interface GlobalFatalErrorState {
  message: string;
  source: string;
  timestamp: string;
}

const fatalError = ref<GlobalFatalErrorState | null>(null);
const errorCount = ref(0);

function sanitizeErrorSummary(raw: unknown): string {
  let msg: string;
  if (raw instanceof Error) {
    msg = raw.message || raw.name || '未知运行时异常';
  } else if (typeof raw === 'string') {
    msg = raw;
  } else {
    msg = '页面渲染或运行发生意外异常';
  }
  const cleaned = msg
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer ***')
    .replace(/sk-[A-Za-z0-9_-]{8,}/g, 'sk-***')
    .trim();
  if (!cleaned) {
    return '页面渲染或运行发生意外异常';
  }
  return cleaned.length > 240 ? `${cleaned.slice(0, 240)}...` : cleaned;
}

export function shouldIgnoreGlobalError(err: unknown): boolean {
  if (err instanceof ApiClientError) {
    return true;
  }
  if (err && typeof err === 'object') {
    const record = err as Record<string, unknown>;
    if (record.code === 'ERR_CANCELED' || record.name === 'AbortError' || record.name === 'CanceledError') {
      return true;
    }
  }
  return false;
}

export function captureGlobalError(err: unknown, source = 'runtime'): boolean {
  if (shouldIgnoreGlobalError(err)) {
    return false;
  }
  errorCount.value += 1;
  fatalError.value = {
    message: sanitizeErrorSummary(err),
    source,
    timestamp: new Date().toISOString(),
  };
  return true;
}

export function clearGlobalError(): void {
  fatalError.value = null;
}

export function resetGlobalErrorBoundary(): void {
  fatalError.value = null;
  errorCount.value = 0;
}

export function useGlobalErrorBoundary() {
  return {
    fatalError,
    errorCount,
    captureGlobalError,
    clearGlobalError,
    resetGlobalErrorBoundary,
  };
}
