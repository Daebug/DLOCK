import { useEffect, useState } from "react";
import { generatePassword, GeneratorOptions } from "./vault";

/** The same limits Rust checks (`generator.rs`). */
const LENGTH = { min: 8, max: 64, initial: 20 };
const WORDS = { min: 3, max: 10, initial: 5 };
const SEPARATORS = [
  { value: "-", label: "Hyphen (-)" },
  { value: ".", label: "Period (.)" },
  { value: "_", label: "Underscore (_)" },
  { value: " ", label: "Space" },
];

interface PasswordGeneratorProps {
  onUse: (password: string) => void;
  onClose: () => void;
}

/** Generates a password in Rust (OS random source) and lets the user put it in the form. */
export function PasswordGenerator({ onUse, onClose }: PasswordGeneratorProps) {
  const [kind, setKind] = useState<GeneratorOptions["kind"]>("random");
  const [length, setLength] = useState(LENGTH.initial);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [words, setWords] = useState(WORDS.initial);
  const [separator, setSeparator] = useState("-");
  const [capitalize, setCapitalize] = useState(false);
  const [generated, setGenerated] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Bumped by "Regenerate" to draw again with the same options.
  const [round, setRound] = useState(0);

  useEffect(() => {
    const options: GeneratorOptions =
      kind === "random"
        ? { kind, length, digits, symbols }
        : { kind, words, separator, capitalize };
    let active = true;
    generatePassword(options).then(
      (password) => {
        if (active) {
          setGenerated(password);
          setError(null);
        }
      },
      (err) => active && setError(String(err)),
    );
    return () => {
      active = false;
    };
  }, [kind, length, digits, symbols, words, separator, capitalize, round]);

  return (
    <div className="generator" role="group" aria-label="Password generator">
      <div className="segmented">
        <button
          type="button"
          className={kind === "random" ? "selected" : undefined}
          onClick={() => setKind("random")}
        >
          Random
        </button>
        <button
          type="button"
          className={kind === "passphrase" ? "selected" : undefined}
          onClick={() => setKind("passphrase")}
        >
          Passphrase
        </button>
      </div>

      {kind === "random" ? (
        <>
          <label className="slider">
            Length: {length}
            <input
              type="range"
              min={LENGTH.min}
              max={LENGTH.max}
              value={length}
              onChange={(event) => setLength(Number(event.target.value))}
            />
          </label>
          <label className="checkbox">
            <input type="checkbox" checked={digits} onChange={(event) => setDigits(event.target.checked)} />
            Digits (0–9)
          </label>
          <label className="checkbox">
            <input type="checkbox" checked={symbols} onChange={(event) => setSymbols(event.target.checked)} />
            Symbols (!@#…)
          </label>
        </>
      ) : (
        <>
          <label className="slider">
            Words: {words}
            <input
              type="range"
              min={WORDS.min}
              max={WORDS.max}
              value={words}
              onChange={(event) => setWords(Number(event.target.value))}
            />
          </label>
          <label className="sort-select">
            Separator
            <select value={separator} onChange={(event) => setSeparator(event.target.value)}>
              {SEPARATORS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </label>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={capitalize}
              onChange={(event) => setCapitalize(event.target.checked)}
            />
            Capitalize words
          </label>
        </>
      )}

      <output className="generated password">{generated ?? "…"}</output>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      <div className="form-buttons">
        <button type="button" className="secondary-button" onClick={onClose}>
          Cancel
        </button>
        <button type="button" className="secondary-button" onClick={() => setRound((n) => n + 1)}>
          Regenerate
        </button>
        <button
          type="button"
          className="primary-button"
          onClick={() => generated !== null && onUse(generated)}
          disabled={generated === null}
        >
          Use
        </button>
      </div>
    </div>
  );
}
