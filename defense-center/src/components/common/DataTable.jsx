// DataTable per SPEC §14 item 5: sticky header, sortable, pagination, density toggle, keyboard focus
import React, { useState, useMemo } from "react";
import { ChevronUp, ChevronDown, ChevronLeft, ChevronRight } from "lucide-react";
import { EmptyState } from "./EmptyState";

export function DataTable({
  columns = [],
  data = [],
  rowKey = "id",
  keyField,
  onRowClick = null,
  emptyMessage = "No records found",
  emptyActionLabel,
  onEmptyAction,
  initialSortField = null,
  initialSortAsc = true,
  pageSize = 15,
  serverPagination = false,
  totalRecords = null,
  currentPage = 1,
  onPageChange = null,
  className = "",
}) {
  const [sortField, setSortField] = useState(initialSortField);
  const [sortAsc, setSortAsc] = useState(initialSortAsc);
  const [localPage, setLocalPage] = useState(1);
  const [density, setDensity] = useState(() => {
    try {
      return localStorage.getItem("sx_density") || "comfortable";
    } catch {
      return "comfortable";
    }
  });

  const toggleDensity = () => {
    setDensity((prev) => {
      const next = prev === "comfortable" ? "compact" : "comfortable";
      try {
        localStorage.setItem("sx_density", next);
      } catch {}
      return next;
    });
  };

  const handleSort = (field) => {
    if (!field) return;
    if (sortField === field) {
      setSortAsc(!sortAsc);
    } else {
      setSortField(field);
      setSortAsc(true);
    }
  };

  // Client-side sorting and pagination if not server-side
  const processedData = useMemo(() => {
    if (serverPagination) return data;

    let res = [...data];
    if (sortField) {
      res.sort((a, b) => {
        const valA = a[sortField];
        const valB = b[sortField];
        if (valA === valB) return 0;
        if (valA === null || valA === undefined) return 1;
        if (valB === null || valB === undefined) return -1;
        if (typeof valA === "number" && typeof valB === "number") {
          return sortAsc ? valA - valB : valB - valA;
        }
        return sortAsc
          ? String(valA).localeCompare(String(valB))
          : String(valB).localeCompare(String(valA));
      });
    }
    return res;
  }, [data, sortField, sortAsc, serverPagination]);

  const activePage = serverPagination ? currentPage : localPage;
  const total = serverPagination ? (totalRecords ?? data.length) : processedData.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  const pageData = useMemo(() => {
    if (serverPagination) return data;
    const start = (localPage - 1) * pageSize;
    return processedData.slice(start, start + pageSize);
  }, [processedData, localPage, pageSize, serverPagination, data]);

  const handlePageSelect = (newPage) => {
    if (newPage < 1 || newPage > totalPages) return;
    if (serverPagination) {
      if (onPageChange) onPageChange(newPage);
    } else {
      setLocalPage(newPage);
    }
  };

  const pyClass = density === "compact" ? "py-2" : "py-3";

  return (
    <div className={`w-full flex flex-col bg-surface border border-border rounded-lg overflow-hidden ${className}`}>
      {/* Controls Bar */}
      <div className="flex items-center justify-between px-4 py-2 border-b border-border text-xs text-muted">
        <div>
          Showing <span className="font-mono text-text">{Math.min(total, (activePage - 1) * pageSize + 1)}</span> to{" "}
          <span className="font-mono text-text">{Math.min(total, activePage * pageSize)}</span> of{" "}
          <span className="font-mono text-text">{total}</span>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={toggleDensity}
            className="inline-flex items-center gap-1 h-6 px-2 rounded hover:bg-raised text-muted hover:text-text transition-colors"
            title="Toggle table row density"
          >
            <span>Density: {density}</span>
          </button>
        </div>
      </div>

      {/* Table Container */}
      <div className="overflow-x-auto w-full">
        <table className="w-full text-left border-collapse text-xs">
          <thead className="sticky top-0 bg-surface border-b border-border text-muted font-medium z-10">
            <tr>
              {columns.map((col) => {
                const fieldKey = col.field;
                const canSort = col.sortable !== false && fieldKey;
                const isSorted = sortField === fieldKey;

                return (
                  <th
                    key={fieldKey || col.header}
                    scope="col"
                    className={`px-4 py-2 font-medium select-none ${col.className || ""} ${
                      canSort ? "cursor-pointer hover:text-text" : ""
                    }`}
                    onClick={() => canSort && handleSort(fieldKey)}
                  >
                    <div className="inline-flex items-center gap-1">
                      <span>{col.header}</span>
                      {canSort && isSorted && (
                        sortAsc ? <ChevronUp className="w-3.5 h-3.5 text-text" /> : <ChevronDown className="w-3.5 h-3.5 text-text" />
                      )}
                    </div>
                  </th>
                );
              })}
            </tr>
          </thead>

          <tbody className="divide-y divide-border">
            {pageData.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className="p-8">
                  <EmptyState
                    title="No records"
                    message={emptyMessage}
                    actionLabel={emptyActionLabel}
                    onAction={onEmptyAction}
                  />
                </td>
              </tr>
            ) : (
              pageData.map((row, idx) => {
                const keyProp = rowKey || keyField || "id";
                const rowKeyValue = typeof keyProp === "function" ? keyProp(row, idx) : (row?.[keyProp] ?? row?.id ?? idx);
                const isClickable = !!onRowClick;

                return (
                  <tr
                    key={rowKeyValue}
                    tabIndex={isClickable ? 0 : undefined}
                    onClick={() => isClickable && onRowClick(row)}
                    onKeyDown={(e) => {
                      if (isClickable && (e.key === "Enter" || e.key === " ")) {
                        e.preventDefault();
                        onRowClick(row);
                      }
                    }}
                    className={`transition-colors ${
                      isClickable
                        ? "cursor-pointer hover:bg-raised focus:bg-raised focus:outline-none focus:ring-1 focus:ring-inset focus:ring-focus"
                        : "hover:bg-raised/50"
                    }`}
                  >
                    {columns.map((col) => {
                      const fieldKey = col.field;
                      const value = fieldKey && row ? row[fieldKey] : undefined;
                      let cellContent = value ?? "—";
                      if (col.render) {
                        try {
                          cellContent = col.render(value, row);
                        } catch {
                          cellContent = "—";
                        }
                      }
                      return (
                        <td
                          key={fieldKey || col.header}
                          className={`px-4 ${pyClass} ${col.cellClassName || ""}`}
                        >
                          {cellContent ?? "—"}
                        </td>
                      );
                    })}
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between px-4 py-2 border-t border-border text-xs">
          <div className="text-muted">
            Page <span className="font-mono text-text">{activePage}</span> of{" "}
            <span className="font-mono text-text">{totalPages}</span>
          </div>
          <div className="flex items-center gap-1">
            <button
              type="button"
              disabled={activePage <= 1}
              onClick={() => handlePageSelect(activePage - 1)}
              className="p-1 rounded text-muted hover:text-text hover:bg-raised disabled:opacity-30 disabled:pointer-events-none transition-colors"
              title="Previous page"
              aria-label="Previous page"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              type="button"
              disabled={activePage >= totalPages}
              onClick={() => handlePageSelect(activePage + 1)}
              className="p-1 rounded text-muted hover:text-text hover:bg-raised disabled:opacity-30 disabled:pointer-events-none transition-colors"
              title="Next page"
              aria-label="Next page"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
