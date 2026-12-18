import { ReactNode, useEffect, useState } from "react";
import { CopyButton } from "./CopyButton";
import { displayTitle } from "./entries";
import { useNotice } from "./useNotice";
import {
  CopyableField,
  copyField,
  deleteEntry,
  EntryDetails as Details,
  getEntry,
  revealPassword,
} from "./vault";
import { VerificationCode } from "./VerificationCode";

const COPIED_LABELS: Record<CopyableField, string> = {
  username: "Username",
  password: "Password",
  otp: "Code",
};

interface EntryDetailsProps {
  id: string;
  /** Back to the list; left out where the list is already on screen beside the entry. */
  onBack?: () => void;
  onEdit: () => void;
  onDeleted: () => void;
  /** Share this entry with another DLOCK. */
  onShare: () => void;
}

/**
 * One entry's fields. The password is fetched only when the user taps Show, and is dropped from
 * state on Hide or when this screen closes (Back or Lock). Copying happens in Rust, so copying
 * never loads the password here.
 */
export function EntryDetails({ id, onBack, onEdit, onDeleted, onShare }: EntryDetailsProps) {
  const [details, setDetails] = useState<Details | null>(null);
  const [password, setPassword] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [revealing, setRevealing] = useState(false);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [notice, setNotice] = useNotice();

  useEffect(() => {
    let active = true;
    getEntry(id).then(
      (loaded) => active && setDetails(loaded),
      (err) => active && setError(String(err)),
    );
    return () => {
      active = false;
    };
  }, [id]);

  /** Copies a field; returns whether it worked (an error is shown here). */
  async function handleCopy(field: CopyableField): Promise<boolean> {
    setError(null);
    try {
      const seconds = await copyField(id, field);
      setNotice(`${COPIED_LABELS[field]} copied. The clipboard clears in ${seconds} s.`);
      return true;
    } catch (err) {
      setError(String(err));
      return false;
    }
  }

  async function handleShow() {
    setRevealing(true);
    setError(null);
    try {
      setPassword(await revealPassword(id));
    } catch (err) {
      setError(String(err));
    } finally {
      setRevealing(false);
    }
  }

  async function handleDelete() {
    setDeleting(true);
    setError(null);
    try {
      await deleteEntry(id);
      onDeleted();
    } catch (err) {
      setError(String(err));
      setDeleting(false);
      setConfirmingDelete(false);
    }
  }

  return (
    <div className="entry-details">
      {onBack && (
        <button type="button" className="link-button" onClick={onBack}>
          ‹ All entries
        </button>
      )}

      {details === null ? (
        !error && <p>Loading…</p>
      ) : (
        <>
          <h2 className="entry-name">{displayTitle(details)}</h2>
          <dl>
            {details.username && (
              <Field label="Username">
                <span className="value-row">
                  <span>{details.username}</span>
                  <CopyButton onCopy={() => handleCopy("username")} />
                </span>
              </Field>
            )}
            {details.hasPassword && (
              <Field label="Password">
                <span className="value-row">
                  <span className="password">{password ?? "••••••••"}</span>
                  <span className="value-actions">
                    <button
                      type="button"
                      className="link-button"
                      onClick={password === null ? () => void handleShow() : () => setPassword(null)}
                      disabled={revealing}
                    >
                      {password === null ? "Show" : "Hide"}
                    </button>
                    <CopyButton onCopy={() => handleCopy("password")} />
                  </span>
                </span>
              </Field>
            )}
            {details.otp && (
              <Field label="Verification code">
                <VerificationCode id={id} onCopy={() => handleCopy("otp")} />
              </Field>
            )}
            {details.otpError && (
              <Field label="Verification code">
                <span className="code-error">Can't show the code: {details.otpError}</span>
              </Field>
            )}
            {details.url && <Field label="Website">{details.url}</Field>}
            {details.passkey && (
              <Field label="Passkey">
                {details.passkey.site}
                {details.passkey.username && ` · ${details.passkey.username}`}
                {!details.passkey.usable && (
                  <span className="hint"> (a kind DLOCK can't use yet; it works in KeePassXC)</span>
                )}
              </Field>
            )}
            {details.tags.length > 0 && <Field label="Tags">{details.tags.join(", ")}</Field>}
            {details.notes && (
              <Field label="Notes">
                <span className="notes">{details.notes}</span>
              </Field>
            )}
          </dl>

          {notice && (
            <p className="notice" role="status">
              {notice}
            </p>
          )}

          {confirmingDelete ? (
            <div className="confirm-box" role="alertdialog" aria-label="Delete entry">
              <p>Move this entry to Recently Deleted?</p>
              <div className="form-buttons">
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => setConfirmingDelete(false)}
                  disabled={deleting}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="danger-button"
                  onClick={() => void handleDelete()}
                  disabled={deleting}
                >
                  {deleting ? "Deleting…" : "Delete"}
                </button>
              </div>
            </div>
          ) : (
            <div className="form-buttons">
              <button type="button" className="danger-button" onClick={() => setConfirmingDelete(true)}>
                Delete
              </button>
              <button type="button" className="secondary-button" onClick={onShare}>
                Share…
              </button>
              <button type="button" className="primary-button" onClick={onEdit}>
                Edit
              </button>
            </div>
          )}
        </>
      )}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="detail-field">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}
