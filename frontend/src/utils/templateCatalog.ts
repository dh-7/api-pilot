import { nextTick } from 'vue';
import type { EnvironmentRead, ExtractRule, PreVarStep, TestCaseRead } from '@/api/types';

export type DynamicFunctionCategory = 'random' | 'time' | 'crypto' | 'calc' | 'string';

export interface DynamicFunctionMeta {
  name: string;
  category: DynamicFunctionCategory;
  signature: string;
  snippet: string;
  description: string;
}

export const DYNAMIC_FUNCTION_CATALOG: readonly DynamicFunctionMeta[] = [
  {
    name: 'calc',
    category: 'calc',
    signature: '$calc(expr)',
    snippet: '{{$calc(1 + 2)}}',
    description: '安全算术求值（支持 + - * / // % 与 round(x, n)）',
  },
  {
    name: 'canonical_query',
    category: 'calc',
    signature: '$canonical_query(k=v, ...)',
    snippet: '{{$canonical_query(a=1, b=2)}}',
    description: '按键 ASCII 升序拼接查询参数串（常用于签名验签）',
  },
  {
    name: 'random_phone',
    category: 'random',
    signature: '$random_phone()',
    snippet: '{{$random_phone()}}',
    description: '生成随机手机号字符串',
  },
  {
    name: 'random_email',
    category: 'random',
    signature: '$random_email()',
    snippet: '{{$random_email()}}',
    description: '生成随机电子邮箱地址',
  },
  {
    name: 'random_str',
    category: 'random',
    signature: '$random_str(length?)',
    snippet: '{{$random_str(12)}}',
    description: '生成指定长度随机字母数字串（默认 8~12）',
  },
  {
    name: 'timestamp',
    category: 'time',
    signature: '$timestamp()',
    snippet: '{{$timestamp()}}',
    description: '当前 UTC Unix 秒级时间戳',
  },
  {
    name: 'timestamp_ms',
    category: 'time',
    signature: '$timestamp_ms()',
    snippet: '{{$timestamp_ms()}}',
    description: '当前 UTC 毫秒级时间戳',
  },
  {
    name: 'uuid',
    category: 'random',
    signature: '$uuid()',
    snippet: '{{$uuid()}}',
    description: '生成标准 UUIDv4 唯一标识',
  },
  {
    name: 'random_int',
    category: 'random',
    signature: '$random_int(min?, max?)',
    snippet: '{{$random_int(1, 1000)}}',
    description: '生成闭区间随机整数',
  },
  {
    name: 'random_date',
    category: 'time',
    signature: '$random_date(fmt?)',
    snippet: '{{$random_date(%Y-%m-%d)}}',
    description: '生成近五年随机日期时间字符串',
  },
  {
    name: 'date_offset',
    category: 'time',
    signature: '$date_offset(days?, hours?, fmt?)',
    snippet: '{{$date_offset(1, 0, %Y-%m-%d)}}',
    description: '当前 UTC 时间偏移指定天数与小时并格式化',
  },
  {
    name: 'md5',
    category: 'crypto',
    signature: '$md5(text)',
    snippet: '{{$md5(payload)}}',
    description: '计算 UTF-8 文本小写 MD5 十六进制摘要',
  },
  {
    name: 'sha256',
    category: 'crypto',
    signature: '$sha256(text)',
    snippet: '{{$sha256(payload)}}',
    description: '计算 UTF-8 文本小写 SHA-256 十六进制摘要',
  },
  {
    name: 'hmac_sha256',
    category: 'crypto',
    signature: '$hmac_sha256(key, msg)',
    snippet: '{{$hmac_sha256({{api_secret}}, payload)}}',
    description: '计算 HMAC-SHA256 十六进制签名（支持嵌套 {{var}}）',
  },
  {
    name: 'hmac_sha1',
    category: 'crypto',
    signature: '$hmac_sha1(key, msg)',
    snippet: '{{$hmac_sha1({{api_secret}}, payload)}}',
    description: '计算 HMAC-SHA1 十六进制签名',
  },
  {
    name: 'hmac_sha512',
    category: 'crypto',
    signature: '$hmac_sha512(key, msg)',
    snippet: '{{$hmac_sha512({{api_secret}}, payload)}}',
    description: '计算 HMAC-SHA512 十六进制签名',
  },
  {
    name: 'url_encode',
    category: 'crypto',
    signature: '$url_encode(text)',
    snippet: '{{$url_encode(hello world)}}',
    description: 'RFC 3986 全编码（safe=""）',
  },
  {
    name: 'url_decode',
    category: 'crypto',
    signature: '$url_decode(text)',
    snippet: '{{$url_decode(hello%20world)}}',
    description: 'URL 百分号解码',
  },
  {
    name: 'aes_gcm_encrypt',
    category: 'crypto',
    signature: '$aes_gcm_encrypt(key_b64, plaintext)',
    snippet: '{{$aes_gcm_encrypt({{aes_key_b64}}, secret_data)}}',
    description: 'AES-GCM 对称加密并输出 Base64(12B nonce + cipher)',
  },
  {
    name: 'base64_encode',
    category: 'crypto',
    signature: '$base64_encode(text)',
    snippet: '{{$base64_encode(hello)}}',
    description: 'UTF-8 字符串转 Base64',
  },
  {
    name: 'base64_decode',
    category: 'crypto',
    signature: '$base64_decode(b64)',
    snippet: '{{$base64_decode(aGVsbG8=)}}',
    description: '严格 Base64 解码为 UTF-8 字符串',
  },
  {
    name: 'sm3',
    category: 'crypto',
    signature: '$sm3(text)',
    snippet: '{{$sm3(payload)}}',
    description: '计算 UTF-8 文本国密 SM3 十六进制摘要',
  },
  {
    name: 'canonical_json',
    category: 'calc',
    signature: '$canonical_json(json_str)',
    snippet: '{{$canonical_json({"b":2,"a":1})}}',
    description: '按键升序输出紧凑规范化 JSON（用于签名原文）',
  },
  {
    name: 'rsa_pss_sign',
    category: 'crypto',
    signature: '$rsa_pss_sign(private_key_pem, message)',
    snippet: '{{$rsa_pss_sign({{rsa_private_key}}, {{sign_base}})}}',
    description: 'RSA-PSS + SHA-256 私钥签名并输出 Base64',
  },
  {
    name: 'jwt_sign',
    category: 'crypto',
    signature: '$jwt_sign(payload_json, secret_or_key, alg?)',
    snippet: '{{$jwt_sign({"sub":"u1"}, {{jwt_secret}}, HS256)}}',
    description: '签发标准 JWT（支持 HS/RS/ES 算法，禁止 none）',
  },
  {
    name: 'json_get',
    category: 'string',
    signature: '$json_get(json_str, path, default?)',
    snippet: '{{$json_get({{payload_json}}, $.data.id)}}',
    description: '从 JSON 串按点路径/JSONPath 读取字段值',
  },
  {
    name: 'join',
    category: 'string',
    signature: '$join(sep, item1, item2, ...)',
    snippet: '{{$join("&", {{a}}, {{b}})}}',
    description: '使用指定分隔符拼接多个片段构造待签名原文',
  },
  {
    name: 'lower',
    category: 'string',
    signature: '$lower(text)',
    snippet: '{{$lower({{raw_text}})}}',
    description: '将字符串转为小写',
  },
  {
    name: 'upper',
    category: 'string',
    signature: '$upper(text)',
    snippet: '{{$upper({{sign_hex}})}}',
    description: '将字符串转为大写（适配大写签名网关）',
  },
  {
    name: 'substr',
    category: 'string',
    signature: '$substr(text, start, end?)',
    snippet: '{{$substr({{nonce}}, 0, 16)}}',
    description: '按索引区间安全截取子串',
  },
  {
    name: 'hex_to_base64',
    category: 'crypto',
    signature: '$hex_to_base64(hex_str)',
    snippet: '{{$hex_to_base64({{hmac_hex}})}}',
    description: '将十六进制摘要转换为 Base64 编码',
  },
  {
    name: 'b64_decode',
    category: 'string',
    signature: '$b64_decode(b64)',
    snippet: '{{$b64_decode({{encoded_b64}})}}',
    description: 'Base64 解码为 UTF-8 明文（兼容 URL-safe 与省略填充）',
  },
  {
    name: 'json_dumps',
    category: 'calc',
    signature: '$json_dumps(value)',
    snippet: '{{$json_dumps({"b":2,"a":1})}}',
    description: '将对象或 JSON 字符串序列化为紧凑 JSON 文本',
  },
  {
    name: 'regex_extract',
    category: 'string',
    signature: '$regex_extract(text, pattern, group?)',
    snippet: '{{$regex_extract({{raw_text}}, id=(\\d+))}}',
    description: '对文本执行正则匹配并提取首个匹配或指定分组',
  },
  {
    name: 'aes_cbc_decrypt',
    category: 'crypto',
    signature: '$aes_cbc_decrypt(key_b64, ciphertext_b64, iv_b64?)',
    snippet: '{{$aes_cbc_decrypt({{aes_key_b64}}, {{_resp_text}})}}',
    description: 'AES-CBC 对称解密并输出 UTF-8 明文（自动去除 PKCS7 填充）',
  },
  {
    name: 'aes_gcm_decrypt',
    category: 'crypto',
    signature: '$aes_gcm_decrypt(key_b64, ciphertext_b64)',
    snippet: '{{$aes_gcm_decrypt({{aes_key_b64}}, {{_resp_text}})}}',
    description: 'AES-GCM 对称解密 Base64(12B nonce + cipher) 并输出 UTF-8 明文',
  },
  {
    name: 'sm4_cbc_decrypt',
    category: 'crypto',
    signature: '$sm4_cbc_decrypt(key, ciphertext_b64, iv?)',
    snippet: '{{$sm4_cbc_decrypt({{sm4_key}}, {{_resp_text}})}}',
    description: '国密 SM4-CBC 对称解密并输出 UTF-8 明文',
  },
  {
    name: 'hmac_sha256_b64',
    category: 'crypto',
    signature: '$hmac_sha256_b64(key, msg)',
    snippet: '{{$hmac_sha256_b64({{api_secret}}, payload)}}',
    description: '计算 HMAC-SHA256 签名并输出 Base64 编码结果',
  },
  {
    name: 'aes_cbc_encrypt',
    category: 'crypto',
    signature: '$aes_cbc_encrypt(key_b64, plaintext, iv_b64?)',
    snippet: '{{$aes_cbc_encrypt({{aes_key_b64}}, hello)}}',
    description: 'AES-CBC 对称加密并输出 Base64（自动 PKCS7 填充，省略 IV 自动随机）',
  },
  {
    name: 'b64_encode',
    category: 'string',
    signature: '$b64_encode(text)',
    snippet: '{{$b64_encode(hello)}}',
    description: 'Base64 编码（$base64_encode 短别名）',
  },
  {
    name: 'hmac_sha512_b64',
    category: 'crypto',
    signature: '$hmac_sha512_b64(key, msg)',
    snippet: '{{$hmac_sha512_b64({{api_secret}}, payload)}}',
    description: '计算 HMAC-SHA512 签名并输出 Base64 编码结果',
  },
  {
    name: 'rsa_oaep_encrypt',
    category: 'crypto',
    signature: '$rsa_oaep_encrypt(public_key_pem, plaintext)',
    snippet: '{{$rsa_oaep_encrypt({{rsa_public_key}}, secret_payload)}}',
    description: 'RSA-OAEP + SHA-256 公钥加密并输出 Base64',
  },
  {
    name: 'rsa_pkcs1_sign',
    category: 'crypto',
    signature: '$rsa_pkcs1_sign(private_key_pem, message)',
    snippet: '{{$rsa_pkcs1_sign({{rsa_private_key}}, {{sign_base}})}}',
    description: 'RSA PKCS#1 v1.5 + SHA-256 私钥签名并输出 Base64',
  },
  {
    name: 'sm4_cbc_encrypt',
    category: 'crypto',
    signature: '$sm4_cbc_encrypt(key, plaintext, iv?)',
    snippet: '{{$sm4_cbc_encrypt({{sm4_key}}, hello)}}',
    description: '国密 SM4-CBC 对称加密并输出 Base64（省略 IV 自动随机）',
  },
];

export type VariableOrigin = 'global' | 'secret' | 'auth' | 'service_url' | 'extracted' | 'pre_var';

export interface AvailableVariableItem {
  name: string;
  snippet: string;
  origin: VariableOrigin;
  sourceLabel: string;
}

export function collectPreVarProducedVars(
  steps: PreVarStep[] | undefined,
  env?: EnvironmentRead | null,
  labelPrefix = '前置变量 (pre_vars)',
): Array<{ name: string; label: string }> {
  const out: Array<{ name: string; label: string }> = [];
  const presets = env?.pre_var_presets ?? {};
  const visitSteps = (list: PreVarStep[] | undefined, prefix: string): void => {
    for (const step of list ?? []) {
      if (!step || typeof step !== 'object') continue;
      const kind = step.kind ?? ('preset' in step ? 'preset' : 'helper' in step ? 'helper' : 'expr');
      if (kind === 'expr' && 'name' in step) {
        const vn = (step.name ?? '').trim();
        if (vn) out.push({ name: vn, label: prefix });
      } else if (kind === 'preset' && 'preset' in step) {
        const pname = (step.preset ?? '').trim();
        const pcfg = presets[pname];
        if (pcfg && Array.isArray(pcfg.steps)) {
          visitSteps(pcfg.steps, `环境预设: ${pname}`);
        }
      } else if (kind === 'helper' && 'helper' in step) {
        const hname = (step.helper ?? '').trim();
        for (const ext of step.extract ?? []) {
          const vn = (ext.var_name ?? '').trim();
          if (vn) out.push({ name: vn, label: `Helper: ${hname}` });
        }
      }
    }
  };
  visitSteps(steps, labelPrefix);
  return out;
}

export function collectAvailableVariables(
  env: EnvironmentRead | null | undefined,
  prereqCases: TestCaseRead[] = [],
  currentExtract: ExtractRule[] = [],
  currentPreVars: PreVarStep[] = [],
  currentPostVars: PreVarStep[] = [],
  authProfile?: string | null,
): AvailableVariableItem[] {
  const seen = new Set<string>();
  const items: AvailableVariableItem[] = [];

  const pushVar = (
    name: string,
    snippet: string,
    origin: VariableOrigin,
    sourceLabel: string,
  ): void => {
    const clean = name.trim();
    if (!clean) return;
    const dedupKey = `${origin}:${clean}`;
    if (seen.has(dedupKey)) return;
    seen.add(dedupKey);
    items.push({ name: clean, snippet, origin, sourceLabel });
  };

  if (env) {
    for (const k of Object.keys(env.global_vars || {})) {
      pushVar(k, `{{${k}}}`, 'global', `全局变量 (${env.name})`);
    }
    for (const sk of env.secret_keys || []) {
      pushVar(sk, `{{${sk}}}`, 'secret', `加密密钥 (${env.name})`);
    }
    if (env.auth_config && typeof env.auth_config.export_var === 'string' && env.auth_config.export_var.trim()) {
      const ev = env.auth_config.export_var.trim();
      pushVar(ev, `{{${ev}}}`, 'auth', '环境自动登录');
    }
    const profileKey = (authProfile ?? '').trim();
    if (profileKey && env.auth_profiles) {
      const profileCfg = env.auth_profiles[profileKey];
      const profileExport =
        typeof profileCfg?.export_var === 'string' ? profileCfg.export_var.trim() : '';
      if (profileExport) {
        pushVar(profileExport, `{{${profileExport}}}`, 'auth', `环境鉴权槽位 (${profileKey})`);
      }
    }
    for (const [alias, svcUrl] of Object.entries(env.service_urls || {})) {
      pushVar(`@${alias}`, `@${alias}/`, 'service_url', `微服务路由 (${svcUrl})`);
    }
    for (const [pname, pcfg] of Object.entries(env.pre_var_presets || {})) {
      if (pcfg?.auto_apply && Array.isArray(pcfg.steps)) {
        for (const item of collectPreVarProducedVars(pcfg.steps, env)) {
          pushVar(item.name, `{{${item.name}}}`, 'pre_var', `自动预设 (${pname})`);
        }
      }
    }
  }

  for (const item of collectPreVarProducedVars(currentPreVars, env)) {
    pushVar(item.name, `{{${item.name}}}`, 'pre_var', item.label);
  }

  for (const item of collectPreVarProducedVars(currentPostVars, env, '后置变量 (post_vars)')) {
    pushVar(item.name, `{{${item.name}}}`, 'pre_var', item.label);
  }

  for (const pc of prereqCases) {
    for (const rule of pc.extract || []) {
      const vn = (rule.var_name ?? '').trim();
      if (vn) {
        pushVar(vn, `{{${vn}}}`, 'extracted', `前置用例: ${pc.case_code || pc.name}`);
      }
    }
  }

  for (const rule of currentExtract) {
    const vn = (rule.var_name ?? '').trim();
    if (vn) {
      pushVar(vn, `{{${vn}}}`, 'extracted', '本用例提取规则');
    }
  }

  return items;
}

/**
 * 兼容 Naive UI NInput 2.40.4 公开类型未暴露 inputElRef/textareaElRef 的轻量接口。
 */
export interface NaiveInputLike {
  inputElRef?: HTMLInputElement | { value?: HTMLInputElement | null } | null;
  textareaElRef?: HTMLTextAreaElement | { value?: HTMLTextAreaElement | null } | null;
  $el?: HTMLElement | null;
}

function resolveNativeInputEl(
  inputComp: NaiveInputLike | null | undefined,
): HTMLInputElement | HTMLTextAreaElement | null {
  if (!inputComp) return null;
  const candidate = inputComp.inputElRef ?? inputComp.textareaElRef;
  if (candidate) {
    if (typeof (candidate as HTMLInputElement).setSelectionRange === 'function') {
      return candidate as HTMLInputElement | HTMLTextAreaElement;
    }
    const unwrapped = (candidate as { value?: HTMLInputElement | HTMLTextAreaElement | null }).value;
    if (unwrapped && typeof unwrapped.setSelectionRange === 'function') {
      return unwrapped;
    }
  }
  const fallback = inputComp.$el?.querySelector('input, textarea');
  if (fallback && typeof (fallback as HTMLInputElement).setSelectionRange === 'function') {
    return fallback as HTMLInputElement | HTMLTextAreaElement;
  }
  return null;
}

export function insertSnippetIntoText(
  current: string,
  snippet: string,
  selectionStart?: number | null,
  selectionEnd?: number | null,
): { value: string; nextCursor: number } {
  const base = current ?? '';
  if (
    typeof selectionStart === 'number' &&
    typeof selectionEnd === 'number' &&
    selectionStart >= 0 &&
    selectionEnd >= selectionStart &&
    selectionStart <= base.length &&
    selectionEnd <= base.length
  ) {
    const value = `${base.slice(0, selectionStart)}${snippet}${base.slice(selectionEnd)}`;
    return { value, nextCursor: selectionStart + snippet.length };
  }
  const value = `${base}${snippet}`;
  return { value, nextCursor: value.length };
}

export function insertIntoNaiveInput(
  inputComp: NaiveInputLike | null | undefined,
  current: string,
  snippet: string,
  applyValue: (nextValue: string) => void,
): void {
  const el = resolveNativeInputEl(inputComp);
  const next = insertSnippetIntoText(
    current,
    snippet,
    el?.selectionStart ?? null,
    el?.selectionEnd ?? null,
  );
  applyValue(next.value);
  void nextTick(() => {
    const target = resolveNativeInputEl(inputComp);
    if (!target) return;
    try {
      target.focus();
      target.setSelectionRange(next.nextCursor, next.nextCursor);
    } catch {
      // 某些非文本 input 类型或已卸载节点会抛错，忽略即可
    }
  });
}
