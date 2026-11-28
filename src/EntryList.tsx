import { useEffect, useMemo, useState } from "react";
import { displayTitle, searchEntries, SORT_LABELS, SortOrder, sortEntries } from "./entries";
import { EntrySummary, listEntries } from "./vault";

interface EntryListProps {
  query: string;
  onQueryChange: (query: string) => void;
  sortOrder: SortOrder;
  onSortOrderChange: (order: SortOrder) => void;
  onSelect: (id: string) => void;
}

export function EntryList({ query, onQueryChange, sortOrder, onSortOrderChange, onSelect }: EntryListProps) {
  const [entries, setEntries] = useState<EntrySummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    listEntries().then(
      (loaded) => active && setEntries(loaded),
      (err) => active && setError(String(err)),
    );
    return () => {
      active = false;
    };
  }, []);

  const shown = useMemo(
    () => (entries === null ? [] : sortEntries(searchEntries(entries, query), sortOrder)),
    [entries, query, sortOrder],
  );

  if (error) {
    return (
      <p className="error" role="alert">
        {error}
      </p>
    );
  }
  if (entries === null) {
    return <p>Loading…</p>;
  }
  if (entries.length === 0) {
    return <p className="empty">No entries yet.</p>;
  }

  return (
    <>
      <div className="list-controls">
        <input
          type="search"
          className="search-input"
          placeholder="Search"
          aria-label="Search entries"
          value={query}
          onChange={(event) => onQueryChange(event.target.value)}
          autoComplete="off"
          spellCheck={false}
        />
        <label className="sort-select">
          Sort by
          <select value={sortOrder} onChange={(event) => onSortOrderChange(event.target.value as SortOrder)}>
            {Object.entries(SORT_LABELS).map(([order, label]) => (
              <option key={order} value={order}>
                {label}
              </option>
            ))}
          </select>
        </label>
      </div>

      {shown.length === 0 ? (
        <p className="empty">No matches.</p>
      ) : (
        <ul className="entry-list">
          {shown.map((entry) => {
            const subtitle = sortOrder === "website" ? entry.url : entry.username;
            return (
              <li key={entry.id}>
                <button type="button" className="entry-row" onClick={() => onSelect(entry.id)}>
                  <span className="entry-title">{displayTitle(entry)}</span>
                  {subtitle && <span className="entry-subtitle">{subtitle}</span>}
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </>
  );
}
