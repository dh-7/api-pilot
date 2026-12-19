import type { CaseModuleSummary } from '@/api/types';

export interface ModuleTreeOption {
  key: string;
  label: string;
  fullPath: string;
  displaySegment: string;
  count: number;
  draftCount: number;
  approvedCount: number;
  rejectedCount: number;
  hasChildren: boolean;
  children?: ModuleTreeOption[];
}

interface MutableNode {
  key: string;
  fullPath: string;
  displaySegment: string;
  count: number;
  draftCount: number;
  approvedCount: number;
  rejectedCount: number;
  children: Map<string, MutableNode>;
}

/**
 * 将扁平模块汇总按 '/' 切分为多级目录树，并在父节点聚合后代与直属计数（零 DB Schema 变更）。
 */
export function buildModuleTree(
  summaries: CaseModuleSummary[],
  formatSegment: (seg: string) => string = (s) => s,
): ModuleTreeOption[] {
  const roots = new Map<string, MutableNode>();

  for (const item of summaries) {
    const raw = String(item.module || '')
      .replace(/\\/g, '/')
      .split('/')
      .map((seg) => seg.trim())
      .filter(Boolean);
    const segments = raw.length > 0 ? raw : ['default'];

    let currentMap = roots;
    const walked: string[] = [];
    for (const seg of segments) {
      walked.push(seg);
      const fullPath = walked.join('/');
      let node = currentMap.get(seg);
      if (!node) {
        node = {
          key: fullPath,
          fullPath,
          displaySegment: formatSegment(seg),
          count: 0,
          draftCount: 0,
          approvedCount: 0,
          rejectedCount: 0,
          children: new Map<string, MutableNode>(),
        };
        currentMap.set(seg, node);
      }
      node.count += Number(item.count || 0);
      node.draftCount += Number(item.draft_count || 0);
      node.approvedCount += Number(item.approved_count || 0);
      node.rejectedCount += Number(item.rejected_count || 0);
      currentMap = node.children;
    }
  }

  function toOptions(map: Map<string, MutableNode>): ModuleTreeOption[] {
    return Array.from(map.values())
      .sort((a, b) => a.fullPath.localeCompare(b.fullPath))
      .map((node) => {
        const childOptions = toOptions(node.children);
        const hasChildren = childOptions.length > 0;
        const opt: ModuleTreeOption = {
          key: node.key,
          label: node.displaySegment,
          fullPath: node.fullPath,
          displaySegment: node.displaySegment,
          count: node.count,
          draftCount: node.draftCount,
          approvedCount: node.approvedCount,
          rejectedCount: node.rejectedCount,
          hasChildren,
        };
        if (hasChildren) {
          opt.children = childOptions;
        }
        return opt;
      });
  }

  return toOptions(roots);
}

/**
 * 递归按关键字过滤多级模块树，保留命中节点的祖先路径。
 */
export function filterModuleTree(
  nodes: ModuleTreeOption[],
  keyword: string,
): ModuleTreeOption[] {
  const q = keyword.trim().toLowerCase();
  if (!q) return nodes;
  const result: ModuleTreeOption[] = [];
  for (const node of nodes) {
    const selfMatched =
      node.fullPath.toLowerCase().includes(q) || node.displaySegment.toLowerCase().includes(q);
    const matchedChildren = node.children ? filterModuleTree(node.children, q) : [];
    if (selfMatched) {
      result.push(node);
    } else if (matchedChildren.length > 0) {
      result.push({
        ...node,
        children: matchedChildren,
      });
    }
  }
  return result;
}
