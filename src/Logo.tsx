/**
 * DLOCK's mark: a padlock whose body is the letter D, with a keyhole cut out. Same shapes as the
 * app icons (src-tauri/icons/source/*.svg). The body takes the text colour, the arch the accent.
 */
export function Logo() {
  return (
    <svg className="logo" viewBox="0 0 64 64" aria-hidden="true" focusable="false">
      {/* The arch lifts while the vault unlocks (App.css). */}
      <path className="shackle" d="M22 28V20a10 10 0 0 1 20 0v8" fill="none" stroke="var(--accent)" strokeWidth="6" />
      <path
        d="M18 26H34A16 16 0 0 1 34 58H18a4 4 0 0 1-4-4V30a4 4 0 0 1 4-4zM30.5 42.92A4.2 4.2 0 1 1 33.5 42.92L34 48H30z"
        fill="currentColor"
        fillRule="evenodd"
      />
    </svg>
  );
}
