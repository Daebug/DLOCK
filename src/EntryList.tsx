import { useEffect, useMemo, useState } from "react";
import { CodeList } from "./CodeList";
import {
  displayTitle,
  entryInitial,
  entrySubtitle,
  filterSection,
  searchEntries,
  Section,
  SECTION_EMPTY,
  SORT_LABELS,
  SortOrder,
  sortEntries,
} from "./entries";
import { Icon } from "./Icon";
import { RecentlyDeleted } from "./RecentlyDeleted";
import { SecurityList } from "./SecurityList";
import { EntrySummary, listEntries } from "./vault";

interface EntryListProps {
  section: Section;
  query: string;
  onQueryChange: (query: string) => void;
  sortOrder: SortOrder;
  onSortOrderChange: (order: SortOrder) => void;
  /** The entry open beside the list (wide screens), highlighted. */
  selectedId: string | null;
  onSelect: (id: string) => void;
}

export function EntryList({
  section,
  query,
  onQueryChange,
  sortOrder,
  onSortOrderChange,
  selectedId,
  onSelect,
}: EntryListProps) {
  const [entries, setEntries] = useState<EntrySummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Restoring from Recently Deleted changes the live entries: counting up reloads them.
  const [reloads, setReloads] = useState(0);

  useEffect(() => {
    let active = true;
    listEntries().then(
      (loaded) => active && setEntries(loaded),
      (err) => active && setError(String(err)),
    );
    return () => {
      active = false;
    };
  }, [reloads]);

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

  return (
    // Keyed by section: a section change replays the screen's entrance (App.css), no reload.
    <div className="section-body" key={section}>
      {section === "deleted" ? (
        <RecentlyDeleted onRestored={() => setReloads((count) => count + 1)} />
      ) : section === "security" ? (
        <SecurityList entries={entries} onSelect={onSelect} />
      ) : (
        <>
          <div className="list-controls">
            <label className="search-field">
              <Icon name="search" />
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
            </label>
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
            <p className="empty">{SECTION_EMPTY[section]}</p>
          ) : shown.length === 0 ? (
            <p className="empty">No matches.</p>
          ) : section === "codes" ? (
            <CodeList entries={shown} sortOrder={sortOrder} selectedId={selectedId} onSelect={onSelect} />
          ) : (
            <ul className="entry-list">
              {shown.map((entry) => {
                const subtitle = entrySubtitle(entry, sortOrder);
                return (
                  <li key={entry.id}>
                    <button
                      type="button"
                      className={entry.id === selectedId ? "entry-row selected" : "entry-row"}
                      aria-current={entry.id === selectedId ? "true" : undefined}
                      onClick={() => onSelect(entry.id)}
                    >
                      <span className="avatar" aria-hidden="true">
                        {entryInitial(entry)}
                      </span>
                      <span className="entry-title">{displayTitle(entry)}</span>
                      {subtitle && <span className="entry-subtitle">{subtitle}</span>}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
    </div>
  );
}
