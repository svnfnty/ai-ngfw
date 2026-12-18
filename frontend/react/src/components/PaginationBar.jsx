export default function PaginationBar({
  pagination,
  onPageChange,
  onPerPageChange,
  busy = false,
  label = "rows",
}) {
  const page = pagination?.page ?? 1;
  const perPage = pagination?.per_page ?? 25;
  const total = pagination?.total ?? 0;
  const totalPages = pagination?.total_pages ?? 1;
  const from = total === 0 ? 0 : (page - 1) * perPage + 1;
  const to = Math.min(page * perPage, total);

  return (
    <div className="pagination-bar">
      <span className="muted">
        Showing {from}–{to} of {total} {label}
      </span>
      <div className="row pagination-controls" style={{ gap: 6, flexWrap: "wrap" }}>
        <span className="muted" style={{ fontSize: 12 }}>Rows per page</span>
        <select
          className="select pagination-size"
          value={perPage}
          onChange={(e) => onPerPageChange(Number(e.target.value))}
          disabled={busy}
        >
          {[10, 25, 50, 100].map((n) => (
            <option key={n} value={n}>{n}</option>
          ))}
        </select>
        <button
          type="button"
          className="btn secondary"
          disabled={busy || page <= 1}
          onClick={() => onPageChange(1)}
        >
          « First
        </button>
        <button
          type="button"
          className="btn secondary"
          disabled={busy || page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          Prev
        </button>
        <span className="muted" style={{ fontSize: 12 }}>
          Page {page} / {totalPages}
        </span>
        <button
          type="button"
          className="btn secondary"
          disabled={busy || page >= totalPages}
          onClick={() => onPageChange(page + 1)}
        >
          Next
        </button>
        <button
          type="button"
          className="btn secondary"
          disabled={busy || page >= totalPages}
          onClick={() => onPageChange(totalPages)}
        >
          Last »
        </button>
      </div>
    </div>
  );
}
