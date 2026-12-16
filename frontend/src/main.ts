import { createApp } from 'vue';
import { createPinia } from 'pinia';
import { VueQueryPlugin } from '@tanstack/vue-query';
import App from './App.vue';
import { router } from './router';
import { captureGlobalError } from './composables/useGlobalErrorBoundary';
import './styles/main.css';

const app = createApp(App);

app.config.errorHandler = (err, _instance, info) => {
  captureGlobalError(err, info || 'vue-error-handler');
};

if (typeof window !== 'undefined') {
  window.addEventListener('unhandledrejection', (event: PromiseRejectionEvent) => {
    captureGlobalError(event.reason, 'unhandledrejection');
  });
}

app.use(createPinia());
app.use(router);
app.use(VueQueryPlugin);

app.mount('#app');
