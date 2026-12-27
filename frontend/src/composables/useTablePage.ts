import { reactive, ref } from 'vue';

/** Naive UI NDataTable 兼容的服务端分页状态与切换控制器。 */
export function useTablePage(defaultPageSize = 20, pageSizes: number[] = [20, 50, 100]) {
  const pagination = reactive({
    page: 1,
    pageSize: defaultPageSize,
    itemCount: 0,
    showSizePicker: true,
    pageSizes,
    prefix: ({ itemCount }: { itemCount?: number }) => `共 ${itemCount ?? 0} 条`,
  });
  const loading = ref(false);

  function offset(): number {
    return Math.max(0, (pagination.page - 1) * pagination.pageSize);
  }

  function resetPage(): void {
    pagination.page = 1;
  }

  /** 当前尾页删空但仍有历史总数时自动回退至有效末页，返回 true 表示需立即重拉当前页。 */
  function clampPageIfOutOfRange(total: number, returnedLength: number): boolean {
    if (returnedLength === 0 && total > 0 && pagination.page > 1) {
      const lastPage = Math.max(1, Math.ceil(total / pagination.pageSize));
      const nextPage = Math.min(pagination.page - 1, lastPage);
      if (nextPage !== pagination.page) {
        pagination.page = nextPage;
        return true;
      }
    }
    return false;
  }

  function bindHandlers(loader: () => unknown) {
    return {
      handlePageChange(page: number): void {
        pagination.page = page;
        void loader();
      },
      handlePageSizeChange(pageSize: number): void {
        pagination.pageSize = pageSize;
        pagination.page = 1;
        void loader();
      },
    };
  }

  return { pagination, loading, offset, resetPage, clampPageIfOutOfRange, bindHandlers };
}
