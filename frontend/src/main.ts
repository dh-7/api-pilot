import { createApp } from 'vue';
import { createPinia } from 'pinia';
import App from './App.vue';
import { router } from './router';
import { captureGlobalError } from './composables/useGlobalErrorBoundary';
import './styles/main.css';

const app = createApp(App);

app.config.errorHandler = (err, _instance, info) => {
  captureGlobalError(err, info || 'vue-error-handler');
};

const PRELOAD_RELOAD_KEY = 'apipilot_vite_preload_reloaded_at';

if (typeof window !== 'undefined') {
  window.addEventListener('unhandledrejection', (event: PromiseRejectionEvent) => {
    captureGlobalError(event.reason, 'unhandledrejection');
  });
  // 版本发布后旧页面动态加载已下线的 hashed chunk 时自动单次刷新，避免白屏
  window.addEventListener('vite:preloadError', (event) => {
    try {
      const now = Date.now();
      const last = Number(window.sessionStorage.getItem(PRELOAD_RELOAD_KEY) || '0');
      if (!Number.isFinite(last) || now - last > 30_000) {
        window.sessionStorage.setItem(PRELOAD_RELOAD_KEY, String(now));
        event.preventDefault();
        window.location.reload();
      }
    } catch {
      // sessionStorage 不可用时交由全局错误边界兜底展示刷新提示
    }
  });
}

app.use(createPinia());
app.use(router);

app.mount('#app');
