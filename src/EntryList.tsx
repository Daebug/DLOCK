import { useEffect, useMemo, useState } from "react";
import { CodeList } from "./CodeList";
import {
  displayTitle,
  entrySubtitle,
  filterSection,
  searchEntries,
  Section,
  SECTION_LABELS,
  SORT_LABELS,
  SortOrder,
  sortEntries,
} from "./entries";
import { EntrySummary, listEntries } from "./vault";

interface EntryListProps {
  section: Section;
  onSectionChange: (section: Section) => void;
  query: string;
  onQueryChange: (query: string) => void;
  sortOrder: SortOrder;
  onSortOrderChange: (order: SortOrder) => void;
  onSelect: (id: string) => void;
}

export function EntryList({
  section,
  onSectionChange,
  query,
  onQueryChange,
  sortOrder,
  onSortOrderChange,
  onSelect,
}: EntryListProps) {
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

  const inSection = useMemo(() => (entries === null ? [] : filterSection(entries, section)), [entries, section]);
  const shown = useMemo(() => sortEntries(searchEntries(inSection, query), sortOrder), [inSection, query, sortOrder]);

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
      <div className="segmented" role="group" aria-label="Section">
        {(Object.keys(SECTION_LABELS) as Section[]).map((key) => (
          <button
            key={key}
            type="button"
            className={section === key ? "selected" : undefined}
            aria-pressed={section === key}
            onClick={() => onSectionChange(key)}
          >
            {SECTION_LABELS[key]}
          </button>
        ))}
      </div>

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

      {inSection.length === 0 ? (
        <p className="empty">No entries with 2FA codes yet.</p>
      ) : shown.length === 0 ? (
        <p className="empty">No matches.</p>
      ) : section === "codes" ? (
        <CodeList entries={shown} sortOrder={sortOrder} onSelect={onSelect} />
      ) : (
        <ul className="entry-list">
          {shown.map((entry) => {
            const subtitle = entrySubtitle(entry, sortOrder);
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
