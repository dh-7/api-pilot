<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { NButton, NSpace, NTag, useMessage } from 'naive-ui';
import { Check, Copy, Wand2 } from 'lucide-vue-next';
import type { Compartment as CompartmentType } from '@codemirror/state';
import type { EditorView as EditorViewType } from '@codemirror/view';
import * as jsYaml from 'js-yaml';
import { useAppStore } from '@/stores/app';

// 模块级单例缓存，确保同一会话打开多个编辑器只加载一次动态 CodeMirror 包
let cmBundlePromise: Promise<{
  EditorState: typeof import('@codemirror/state').EditorState;
  Compartment: typeof import('@codemirror/state').Compartment;
  EditorView: typeof import('@codemirror/view').EditorView;
  keymap: typeof import('@codemirror/view').keymap;
  basicSetup: typeof import('codemirror').basicSetup;
  defaultKeymap: typeof import('@codemirror/commands').defaultKeymap;
  json: typeof import('@codemirror/lang-json').json;
  yaml: typeof import('@codemirror/lang-yaml').yaml;
  oneDark: typeof import('@codemirror/theme-one-dark').oneDark;
}> | null = null;

function loadCodeMirror() {
  cmBundlePromise ??= Promise.all([
    import('@codemirror/state'),
    import('@codemirror/view'),
    import('codemirror'),
    import('@codemirror/commands'),
    import('@codemirror/lang-json'),
    import('@codemirror/lang-yaml'),
    import('@codemirror/theme-one-dark'),
  ])
    .then(([state, viewMod, cm, commands, langJson, langYaml, oneDarkMod]) => ({
      EditorState: state.EditorState,
      Compartment: state.Compartment,
      EditorView: viewMod.EditorView,
      keymap: viewMod.keymap,
      basicSetup: cm.basicSetup,
      defaultKeymap: commands.defaultKeymap,
      json: langJson.json,
      yaml: langYaml.yaml,
      oneDark: oneDarkMod.oneDark,
    }))
    .catch((err: unknown) => {
      // 清空失败缓存，确保网络抖动后下次挂载仍可重试加载
      cmBundlePromise = null;
      throw err;
    });
  return cmBundlePromise;
}

type CodeMirrorBundle = Awaited<ReturnType<typeof loadCodeMirror>>;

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
const loadingEditor = ref(true);
const copied = ref(false);
let cmBundle: CodeMirrorBundle | null = null;
let view: EditorViewType | null = null;
let languageCompartment: CompartmentType | null = null;
let themeCompartment: CompartmentType | null = null;
let readonlyCompartment: CompartmentType | null = null;
let syncingFromProps = false;
let disposed = false;

function getLanguageExtension(cm: CodeMirrorBundle, lang: 'json' | 'yaml') {
  return lang === 'yaml' ? cm.yaml() : cm.json();
}

function getThemeExtension(cm: CodeMirrorBundle, dark: boolean) {
  const baseTheme = cm.EditorView.theme({
    '&': {
      fontSize: '12px',
      borderRadius: '6px',
      border: '1px solid rgba(128, 128, 128, 0.24)',
      minHeight: props.minHeight,
      maxHeight: props.maxHeight,
    },
    '.cm-scroller': {
      overflow: 'auto',
      fontFamily:
        "'JetBrains Mono', 'Fira Code', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    },
    '.cm-content': {
      minHeight: props.minHeight,
    },
  });
  return dark ? [cm.oneDark, baseTheme] : [baseTheme];
}

async function createEditor(): Promise<void> {
  let cm: CodeMirrorBundle;
  try {
    cm = await loadCodeMirror();
  } catch {
    if (!disposed) {
      loadingEditor.value = false;
      message.error('代码编辑器加载失败，请刷新或重试');
    }
    return;
  }
  if (disposed || !hostRef.value) return;
  cmBundle = cm;
  languageCompartment = new cm.Compartment();
  themeCompartment = new cm.Compartment();
  readonlyCompartment = new cm.Compartment();

  const state = cm.EditorState.create({
    doc: props.modelValue ?? '',
    extensions: [
      cm.basicSetup,
      cm.keymap.of(cm.defaultKeymap),
      languageCompartment.of(getLanguageExtension(cm, props.language)),
      themeCompartment.of(getThemeExtension(cm, appStore.isDark)),
      readonlyCompartment.of(cm.EditorState.readOnly.of(props.readonly)),
      cm.EditorView.updateListener.of((update) => {
        if (update.docChanged && !syncingFromProps) {
          emit('update:modelValue', update.state.doc.toString());
        }
      }),
    ],
  });
  view = new cm.EditorView({ state, parent: hostRef.value });
  loadingEditor.value = false;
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
  if (!raw) return;
  try {
    if (props.language === 'json') {
      emit('update:modelValue', JSON.stringify(JSON.parse(raw), null, 2));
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
      view.dispatch({ changes: { from: 0, to: current.length, insert: incoming } });
      syncingFromProps = false;
    }
  },
);

watch(
  () => props.language,
  (nextLang) => {
    if (!view || !cmBundle || !languageCompartment) return;
    view.dispatch({
      effects: languageCompartment.reconfigure(getLanguageExtension(cmBundle, nextLang)),
    });
  },
);

watch(
  () => appStore.isDark,
  (dark) => {
    if (!view || !cmBundle || !themeCompartment) return;
    view.dispatch({
      effects: themeCompartment.reconfigure(getThemeExtension(cmBundle, dark)),
    });
  },
);

watch(
  () => props.readonly,
  (ro) => {
    if (!view || !cmBundle || !readonlyCompartment) return;
    view.dispatch({
      effects: readonlyCompartment.reconfigure(cmBundle.EditorState.readOnly.of(ro)),
    });
  },
);

onMounted(() => {
  void createEditor();
});

onBeforeUnmount(() => {
  disposed = true;
  view?.destroy();
  view = null;
});

function insertText(snippet: string): void {
  if (!view || props.readonly || !snippet) return;
  const sel = view.state.selection.main;
  view.dispatch({
    changes: { from: sel.from, to: sel.to, insert: snippet },
    selection: { anchor: sel.from + snippet.length },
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
    <div
      ref="hostRef"
      :class="{ 'code-editor-skeleton': loadingEditor }"
      :style="loadingEditor ? { minHeight } : undefined"
    />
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

.code-editor-skeleton {
  border-radius: 6px;
  border: 1px solid rgba(128, 128, 128, 0.24);
  background: var(--ap-surface-subtle);
}
</style>
