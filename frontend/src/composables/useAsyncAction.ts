import type { Ref } from 'vue';
import { ref } from 'vue';
import type { MessageApi } from 'naive-ui';
import { extractApiErrorMessage } from '@/api/client';

export interface AsyncActionOptions {
  successMessage?: string;
  errorPrefix?: string;
  rethrow?: boolean;
  /** 可选局部 loading 状态引用，便于单视图多按钮独立控态。 */
  loadingRef?: Ref<boolean>;
}

/** 统一包装异步操作 loading 状态与 Naive UI 错误提示，消除重复 try/catch/finally 样板。 */
export function useAsyncAction(message?: Pick<MessageApi, 'success' | 'error'>) {
  const loading = ref(false);

  async function runAction<T>(
    task: () => Promise<T>,
    options: AsyncActionOptions = {},
  ): Promise<T | undefined> {
    const busy = options.loadingRef ?? loading;
    busy.value = true;
    try {
      const result = await task();
      if (options.successMessage) {
        message?.success(options.successMessage);
      }
      return result;
    } catch (error) {
      const msg = extractApiErrorMessage(error);
      message?.error(options.errorPrefix ? `${options.errorPrefix}：${msg}` : msg);
      if (options.rethrow) {
        throw error;
      }
      return undefined;
    } finally {
      busy.value = false;
    }
  }

  return { loading, runAction };
}
