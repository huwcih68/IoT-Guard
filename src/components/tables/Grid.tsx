import { useLabel } from '@/i18n/labels'
import { useEffect, useMemo, useState, useRef, type ReactNode } from 'react'
import {
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type RowSelectionState,
  type SortingState,
} from '@tanstack/react-table'
import { useVirtualizer } from '@tanstack/react-virtual'
import { ArrowUpDown, ArrowUp, ArrowDown, ChevronRight, ChevronLeft, Download, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Blank } from '@/components/ui/shared'
import { useWorkspace } from '@/services/workspace'
import { count, toCSV } from '@/lib/utils'
import { useT } from '@/stores/ui'
export type Col<T> = [string, (row: T) => string | number | null | undefined, ((row: T) => ReactNode)?]
interface GridProps<T extends object> {
  data: T[]
  cols: Col<T>[]
  open?: (row: T) => void
  tools?: ReactNode
  batch?: (rows: T[], clear: () => void) => ReactNode
  rowId?: (r: T) => string
  virtual?: boolean
  initial?: string
}
export function Grid<T extends object>({
  data,
  cols,
  open,
  tools,
  batch,
  rowId,
  virtual = false,
  initial = '',
}: GridProps<T>) {
  const { save, busy } = useWorkspace(),
    t = useT(),
    label = useLabel()
  const [sorting, setSorting] = useState<SortingState>([]),
    [selection, setSelection] = useState<RowSelectionState>({}),
    [search, setSearch] = useState(initial)
  const columns = useMemo<ColumnDef<T>[]>(
    () =>
      cols.map(([header, accessorFn, render], i) => ({
        id: String(i),
        header,
        accessorFn,
        enableGlobalFilter: true,
        cell: ({ row }) => (render ? render(row.original) : (accessorFn(row.original) ?? '—')),
      })),
    [cols],
  )
  const table = useReactTable({
    data,
    columns,
    getRowId: rowId,
    state: { sorting, rowSelection: selection, globalFilter: search },
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    getPaginationRowModel: virtual ? undefined : getPaginationRowModel(),
    onRowSelectionChange: setSelection,
    onSortingChange: setSorting,
    getColumnCanGlobalFilter: () => true,
    initialState: { pagination: { pageSize: 20, pageIndex: 0 } },
  })
  const rows = table.getRowModel().rows,
    selected = table.getFilteredSelectedRowModel().rows.map((row) => row.original),
    all = table.getFilteredRowModel().rows
  const viewport = useRef<HTMLDivElement>(null),
    [follow, setFollow] = useState(false)
  const list = useVirtualizer({
    count: virtual ? rows.length : 0,
    getScrollElement: () => viewport.current,
    estimateSize: () => 44,
    overscan: 8,
  })
  useEffect(() => {
    if (virtual && follow && rows.length) list.scrollToIndex(rows.length - 1, { align: 'end' })
  }, [virtual, follow, list, rows.length])
  const items = list.getVirtualItems(),
    space = items[0]?.start ?? 0,
    end = items.at(-1)?.end ?? 0
  return (
    <section className="panel grid-panel">
      <div className="toolbar">
        <label className="search-input">
          <Search />
          <input
            type="search"
            placeholder={t('Search rows…', 'Tìm trong bảng…')}
            value={search}
            onChange={(e) => {
              setSearch(e.target.value)
              table.resetPageIndex()
              viewport.current?.scrollTo(0, 0)
            }}
          />
        </label>
        {tools}
        {virtual && (
          <label className="check">
            <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} />
            {t('Auto-scroll', 'Tự cuộn')}
          </label>
        )}
        <span className="grow" />
        {batch && selected.length > 0 && (
          <>
            <span>
              {selected.length} {t('selected', 'đã chọn')}
            </span>
            {batch(selected, () => setSelection({}))}
          </>
        )}
        <Button
          disabled={!all.length || busy}
          onClick={() =>
            save(
              'csv',
              toCSV(selected.length ? selected : table.getSortedRowModel().rows.map((r) => r.original)),
            )
          }
        >
          <Download /> CSV
        </Button>
      </div>
      <div ref={viewport} className={'table-scroll ' + (virtual ? 'virtual' : '')}>
        <table>
          <thead>
            {table.getHeaderGroups().map((group) => (
              <tr key={group.id}>
                {batch && (
                  <th>
                    <input
                      aria-label={t('Select page', 'Chọn trang')}
                      type="checkbox"
                      checked={table.getIsAllPageRowsSelected()}
                      onChange={table.getToggleAllPageRowsSelectedHandler()}
                    />
                  </th>
                )}
                {group.headers.map((h) => {
                  const sort = h.column.getIsSorted(),
                    Icon = sort === 'asc' ? ArrowUp : sort === 'desc' ? ArrowDown : ArrowUpDown
                  return (
                    <th key={h.id} aria-sort={sort ? (sort === 'asc' ? 'ascending' : 'descending') : 'none'}>
                      <button onClick={h.column.getToggleSortingHandler()}>
                        {label(String(h.column.columnDef.header ?? ''))}
                        <Icon size={13} />
                      </button>
                    </th>
                  )
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {virtual && space > 0 && <tr aria-hidden style={{ height: space }} />}
            {(virtual ? items.map((x) => rows[x.index]) : rows).map((row) => (
              <tr
                key={row.id}
                data-selected={row.getIsSelected()}
                className={open ? 'clickable' : ''}
                tabIndex={open ? 0 : undefined}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && e.currentTarget === e.target) open?.(row.original)
                }}
                onClick={() => open?.(row.original)}
              >
                {batch && (
                  <td onClick={(e) => e.stopPropagation()}>
                    <input
                      aria-label={t('Select row', 'Chọn hàng')}
                      type="checkbox"
                      checked={row.getIsSelected()}
                      onChange={row.getToggleSelectedHandler()}
                    />
                  </td>
                )}
                {row.getVisibleCells().map((c) => (
                  <td key={c.id}>{flexRender(c.column.columnDef.cell, c.getContext())}</td>
                ))}
              </tr>
            ))}
            {virtual && end > 0 && <tr aria-hidden style={{ height: list.getTotalSize() - end }} />}
          </tbody>
        </table>
      </div>
      {!rows.length && <Blank />}
      <footer className="toolbar">
        <span>
          {count(all.length)} {t('rows', 'hàng')}
        </span>
        <span className="grow" />
        {!virtual && (
          <>
            <Button
              size="icon"
              variant="ghost"
              aria-label={t('Previous page', 'Trang trước')}
              disabled={!table.getCanPreviousPage()}
              onClick={() => table.previousPage()}
            >
              <ChevronLeft />
            </Button>
            {table.getState().pagination.pageIndex + 1} / {Math.max(1, table.getPageCount())}
            <Button
              size="icon"
              variant="ghost"
              aria-label={t('Next page', 'Trang sau')}
              disabled={!table.getCanNextPage()}
              onClick={() => table.nextPage()}
            >
              <ChevronRight />
            </Button>
          </>
        )}
      </footer>
    </section>
  )
}
