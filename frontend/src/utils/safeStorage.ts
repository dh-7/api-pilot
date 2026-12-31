export type StorageKind = 'local' | 'session';

function toStorage(candidate: unknown): Storage | null {
  try {
    if (!candidate || typeof candidate !== 'object') {
      return null;
    }
    const store = candidate as Partial<Storage>;
    if (
      typeof store.getItem !== 'function' ||
      typeof store.setItem !== 'function' ||
      typeof store.removeItem !== 'function'
    ) {
      return null;
    }
    return store as Storage;
  } catch {
    return null;
  }
}

/**
 * 解析浏览器 Storage 实例。
 * 受限浏览器或沙箱 iframe 中访问 localStorage/sessionStorage 属性 getter 本身
 * 就可能抛出 SecurityError，因此属性访问必须整体包裹在 try 内。
 */
export function resolveStorage(kind: StorageKind): Storage | null {
  try {
    if (kind === 'local') {
      if (typeof window !== 'undefined') {
        const fromWindow = toStorage(window.localStorage);
        if (fromWindow) {
          return fromWindow;
        }
      }
      return toStorage(globalThis.localStorage);
    }
    if (typeof window !== 'undefined') {
      const fromWindow = toStorage(window.sessionStorage);
      if (fromWindow) {
        return fromWindow;
      }
    }
    return toStorage(globalThis.sessionStorage);
  } catch {
    return null;
  }
}

export function safeGetItem(kind: StorageKind, key: string): string | null {
  const storage = resolveStorage(kind);
  if (!storage) {
    return null;
  }
  try {
    return storage.getItem(key);
  } catch {
    return null;
  }
}

export function safeSetItem(kind: StorageKind, key: string, value: string): boolean {
  const storage = resolveStorage(kind);
  if (!storage) {
    return false;
  }
  try {
    storage.setItem(key, value);
    return true;
  } catch {
    return false;
  }
}

export function safeRemoveItem(kind: StorageKind, key: string): boolean {
  const storage = resolveStorage(kind);
  if (!storage) {
    return false;
  }
  try {
    storage.removeItem(key);
    return true;
  } catch {
    return false;
  }
}
