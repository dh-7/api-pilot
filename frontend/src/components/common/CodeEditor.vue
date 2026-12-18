<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { NButton, NSpace, NTag, useMessage } from 'naive-ui';
import { Check, Copy, Wand2 } from 'lucide-vue-next';
import { EditorState, Compartment } from '@codemirror/state';
import { EditorView, keymap } from '@codemirror/view';
import { basicSetup } from 'codemirror';
import { defaultKeymap } from '@codemirror/commands';
import { json } from '@codemirror/lang-json';
import { yaml } from '@codemirror/lang-yaml';
import { oneDark } from '@codemirror/theme-one-dark';
import * as jsYaml from 'js-yaml';
import { useAppStore } from '@/stores/app';

interface Props {
  modelValue: string;
  language?: 'json' | 'yaml';
  readonly?: boolean;
  minHeight?: string;
  maxHeight?: string;
  showToolbar?: boolean;
}

const props = withDefaults(defineProps<Props>(), {
  language: 'json',
  readonly: false,
  minHeight: '140px',
  maxHeight: '420px',
  showToolbar: true,
});

const emit = defineEmits<{
  'update:modelValue': [value: string];
}>();

const message = useMessage();
const appStore = useAppStore();

const hostRef = ref<HTMLElement | null>(null);
const copied = ref(false);
let view: EditorView | null = null;
let syncingFromProps = false;

const languageCompartment = new Compartment();
const themeCompartment = new Compartment();
const readonlyCompartment = new Compartment();

function getLanguageExtension(lang: 'json' | 'yaml') {
  return lang === 'yaml' ? yaml() : json();
}

function getThemeExtension(dark: boolean) {
  const baseTheme = EditorView.theme({
    '&': {
      fontSize: '12px',
      borderRadius: '6px',
      border: '1px solid rgba(128, 128, 128, 0.24)',
      minHeight: props.minHeight,
      maxHeight: props.maxHeight,
    },
    '.cm-scroller': {
      overflow: 'auto',
      fontFamily: "'JetBrains Mono', 'Fira Code', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    },
    '.cm-content': {
      minHeight: props.minHeight,
    },
  });
  return dark ? [oneDark, baseTheme] : [baseTheme];
}

function createEditor(): void {
  if (!hostRef.value) {
    return;
  }
  const state = EditorState.create({
    doc: props.modelValue ?? '',
    extensions: [
      basicSetup,
      keymap.of(defaultKeymap),
      languageCompartment.of(getLanguageExtension(props.language)),
      themeCompartment.of(getThemeExtension(appStore.isDark)),
      readonlyCompartment.of(EditorState.readOnly.of(props.readonly)),
      EditorView.updateListener.of((update) => {
        if (update.docChanged && !syncingFromProps) {
          emit('update:modelValue', update.state.doc.toString());
        }
      }),
    ],
  });
  view = new EditorView({
    state,
    parent: hostRef.value,
  });
}

async function handleCopy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(props.modelValue ?? '');
    copied.value = true;
    window.setTimeout(() => {
      copied.value = false;
    }, 1500);
  } catch {
    message.error('复制失败，请检查浏览器剪贴板权限');
  }
}

function handleFormat(): void {
  const raw = (props.modelValue ?? '').trim();
  if (!raw) {
    return;
  }
  try {
    if (props.language === 'json') {
      const parsed: unknown = JSON.parse(raw);
      emit('update:modelValue', JSON.stringify(parsed, null, 2));
    } else {
      const parsed: unknown = jsYaml.load(raw);
      emit(
        'update:modelValue',
        jsYaml.dump(parsed, { noRefs: true, lineWidth: -1, sortKeys: false }),
      );
    }
    message.success('格式化完成');
  } catch (error) {
    message.error(error instanceof Error ? `语法错误：${error.message}` : '格式化失败');
  }
}

watch(
  () => props.modelValue,
  (nextVal) => {
    if (!view) return;
    const current = view.state.doc.toString();
    const incoming = nextVal ?? '';
    if (current !== incoming) {
      syncingFromProps = true;
      view.dispatch({
        changes: { from: 0, to: current.length, insert: incoming },
      });
      syncingFromProps = false;
    }
  },
);

watch(
  () => props.language,
  (nextLang) => {
    if (!view) return;
    view.dispatch({
      effects: languageCompartment.reconfigure(getLanguageExtension(nextLang)),
    });
  },
);

watch(
  () => appStore.isDark,
  (dark) => {
    if (!view) return;
    view.dispatch({
      effects: themeCompartment.reconfigure(getThemeExtension(dark)),
    });
  },
);

watch(
  () => props.readonly,
  (ro) => {
    if (!view) return;
    view.dispatch({
      effects: readonlyCompartment.reconfigure(EditorState.readOnly.of(ro)),
    });
  },
);

onMounted(() => {
  createEditor();
});

onBeforeUnmount(() => {
  view?.destroy();
  view = null;
});

function insertText(snippet: string): void {
  if (!view || props.readonly || !snippet) {
    return;
  }
  const sel = view.state.selection.main;
  const nextAnchor = sel.from + snippet.length;
  view.dispatch({
    changes: { from: sel.from, to: sel.to, insert: snippet },
    selection: { anchor: nextAnchor },
  });
  view.focus();
}

defineExpose({ insertText });
</script>

<template>
  <div class="code-editor-wrapper">
    <div v-if="showToolbar" class="editor-toolbar">
      <NTag size="tiny" :bordered="false" class="mono-text">{{ language.toUpperCase() }}</NTag>
      <NSpace :size="6" align="center">
        <slot name="toolbar-extra" />
        <NButton v-if="!readonly" size="tiny" quaternary @click="handleFormat">
          <template #icon><Wand2 :size="12" /></template>
          格式化
        </NButton>
        <NButton size="tiny" quaternary @click="handleCopy">
          <template #icon>
            <Check v-if="copied" :size="12" />
            <Copy v-else :size="12" />
          </template>
          {{ copied ? '已复制' : '复制' }}
        </NButton>
      </NSpace>
    </div>
    <div ref="hostRef" />
  </div>
</template>

<style scoped>
.code-editor-wrapper {
  width: 100%;
}

.editor-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 4px;
}
</style>
