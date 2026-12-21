import { onBeforeUnmount, onMounted, ref } from 'vue';

/** 响应式跟踪浏览器窗口宽度（SSR/单测环境安全回退为 1280px）。 */
export function useWindowWidth(initial = 1280) {
  const width = ref(typeof window === 'undefined' ? initial : window.innerWidth);
  const onResize = () => {
    width.value = window.innerWidth;
  };
  onMounted(() => {
    window.addEventListener('resize', onResize, { passive: true });
  });
  onBeforeUnmount(() => {
    window.removeEventListener('resize', onResize);
  });
  return width;
}
