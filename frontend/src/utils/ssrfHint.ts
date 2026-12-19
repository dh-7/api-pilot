const SSRF_GUIDANCE_MARKER = '排障提示：';
const SSRF_GUIDANCE_TEXT =
  '排障提示：若目标为内网测试服务或本机代理 Fake-IP 域名（如 198.18.x.x），请在后端 .env 配置 ALLOWED_TARGET_HOSTS 白名单，或仅在开发环境启用 ALLOW_PRIVATE_NETWORK_URLS=true。';

const SSRF_ERROR_PATTERN =
  /non-global\/private IP|Blocked private\/local host|Outbound IP rejected/i;

/**
 * 为后端 SSRF 拦截报错幂等追加中文排障提示（严禁对云元数据 metadata 误导加白名单）。
 */
export function appendSsrfGuidance(message: string): string {
  if (!message || typeof message !== 'string') {
    return message;
  }
  if (message.includes(SSRF_GUIDANCE_MARKER)) {
    return message;
  }
  if (/metadata/i.test(message)) {
    return message;
  }
  if (!SSRF_ERROR_PATTERN.test(message)) {
    return message;
  }
  return `${message}\n${SSRF_GUIDANCE_TEXT}`;
}
