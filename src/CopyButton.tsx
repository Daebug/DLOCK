import { useEffect, useState } from "react";
import { Icon } from "./Icon";

/** How long the button says "Copied" after a successful copy. */
const COPIED_MS = 1500;

interface CopyButtonProps {
  /** Copies the value; resolves to whether it worked (the caller shows any error). */
  onCopy: () => Promise<boolean>;
}

/** A "Copy" link that turns into "✓ Copied" for a moment after a successful copy. */
export function CopyButton({ onCopy }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) {
      return;
    }
    const timer = setTimeout(() => setCopied(false), COPIED_MS);
    return () => clearTimeout(timer);
  }, [copied]);

  return (
    <button
      type="button"
      className={copied ? "link-button copy-button copied" : "link-button copy-button"}
      onClick={() => void onCopy().then(setCopied)}
    >
      {copied ? (
        <>
          <Icon name="check" />
          Copied
        </>
      ) : (
        "Copy"
      )}
    </button>
  );
}
