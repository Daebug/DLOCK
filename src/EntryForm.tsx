import { FormEvent, useEffect, useState } from "react";
import {
  emptyForm,
  EntryFormValues,
  formFromDetails,
  isFormChanged,
  toEntryInput,
  validateEntry,
} from "./entryFormValues";
import { OtpFormSection } from "./OtpFormSection";
import { PasswordGenerator } from "./PasswordGenerator";
import { createEntry, getEntry, OtpInfo, revealPassword, updateEntry } from "./vault";

/** The entry's 2FA as saved, to show in the form (never its secret). */
interface SavedOtp {
  info: OtpInfo | null;
  error: string | null;
}

const NO_OTP: SavedOtp = { info: null, error: null };

interface EntryFormProps {
  /** The entry to edit, or null for a new entry. */
  id: string | null;
  /** A new Wi-Fi network (network name + password only, saved in the vault's Wi-Fi group). */
  wifi?: boolean;
  onSaved: (id: string) => void;
  onCancel: () => void;
}

/**
 * Add or edit an entry. When editing, the current password is only loaded if the user taps Show;
 * otherwise it is sent as unchanged.
 */
export function EntryForm({ id, wifi = false, onSaved, onCancel }: EntryFormProps) {
  const [initial, setInitial] = useState<EntryFormValues | null>(id === null ? emptyForm() : null);
  const [values, setValues] = useState<EntryFormValues | null>(initial);
  const [savedOtp, setSavedOtp] = useState<SavedOtp>(NO_OTP);
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [revealing, setRevealing] = useState(false);
  const [generatorOpen, setGeneratorOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (id === null) {
      return;
    }
    let active = true;
    getEntry(id).then(
      (details) => {
        if (active) {
          setInitial(formFromDetails(details));
          setValues(formFromDetails(details));
          setSavedOtp({ info: details.otp, error: details.otpError });
        }
      },
      (err) => active && setError(String(err)),
    );
    return () => {
      active = false;
    };
  }, [id]);

  if (initial === null || values === null) {
    return error ? (
      <p className="error" role="alert">
        {error}
      </p>
    ) : (
      <p>Loading…</p>
    );
  }

  function update(fields: Partial<EntryFormValues>) {
    setValues((current) => (current === null ? current : { ...current, ...fields }));
  }

  async function handleShowPassword() {
    if (showPassword) {
      setShowPassword(false);
      return;
    }
    if (id !== null && values?.password === null) {
      setRevealing(true);
      setError(null);
      try {
        const password = await revealPassword(id);
        // Loading the password isn't a change, so the saved starting point gets it too.
        setInitial((current) => (current === null ? current : { ...current, password }));
        update({ password });
      } catch (err) {
        setError(String(err));
        return;
      } finally {
        setRevealing(false);
      }
    }
    setShowPassword(true);
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (values === null) {
      return;
    }
    const problem = validateEntry(values);
    if (problem) {
      setError(problem);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const input = toEntryInput(values);
      if (id === null) {
        onSaved(await createEntry(input, wifi));
      } else {
        await updateEntry(id, input);
        onSaved(id);
      }
    } catch (err) {
      setError(String(err));
      setBusy(false);
    }
  }

  const changed = isFormChanged(initial, values);

  return (
    <form className="entry-form" onSubmit={handleSubmit}>
      <h2>{id !== null ? "Edit entry" : wifi ? "New Wi-Fi network" : "New entry"}</h2>

      <TextField
        label={wifi ? "Network name" : "Title"}
        value={values.title}
        onChange={(title) => update({ title })}
        disabled={busy}
      />
      {!wifi && (
        <TextField
          label="Username"
          value={values.username}
          onChange={(username) => update({ username })}
          disabled={busy}
        />
      )}
      <label className="field">
        Password
        <span className="password-input">
          <input
            type={showPassword ? "text" : "password"}
            value={values.password ?? ""}
            placeholder={values.password === null ? "Unchanged" : undefined}
            onChange={(event) => update({ password: event.target.value })}
            autoComplete="off"
            spellCheck={false}
            disabled={busy}
          />
          <button
            type="button"
            className="link-button"
            onClick={() => void handleShowPassword()}
            disabled={busy || revealing}
          >
            {showPassword ? "Hide" : "Show"}
          </button>
        </span>
      </label>
      {generatorOpen ? (
        <PasswordGenerator
          onUse={(password) => {
            update({ password });
            setShowPassword(true);
            setGeneratorOpen(false);
          }}
          onClose={() => setGeneratorOpen(false)}
        />
      ) : (
        <button
          type="button"
          className="link-button generate-link"
          onClick={() => setGeneratorOpen(true)}
          disabled={busy}
        >
          Generate password…
        </button>
      )}
      {!wifi && (
        <TextField label="Website" value={values.url} onChange={(url) => update({ url })} disabled={busy} />
      )}
      <label className="field">
        Notes
        <textarea
          value={values.notes}
          onChange={(event) => update({ notes: event.target.value })}
          rows={4}
          spellCheck={false}
          disabled={busy}
        />
      </label>
      <TextField
        label="Tags (comma-separated)"
        value={values.tags}
        onChange={(tags) => update({ tags })}
        disabled={busy}
      />
      {!wifi && (
        <OtpFormSection
          current={savedOtp.info}
          currentError={savedOtp.error}
          value={values.otp}
          onChange={(otp) => update({ otp })}
          disabled={busy}
        />
      )}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      <div className="form-buttons">
        <button type="button" className="secondary-button" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
        <button type="submit" className="primary-button" disabled={busy || !changed}>
          {busy ? "Saving…" : "Save"}
        </button>
      </div>
    </form>
  );
}

interface TextFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  disabled: boolean;
}

function TextField({ label, value, onChange, disabled }: TextFieldProps) {
  return (
    <label className="field">
      {label}
      <input
        type="text"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        autoComplete="off"
        spellCheck={false}
        disabled={disabled}
      />
    </label>
  );
}
