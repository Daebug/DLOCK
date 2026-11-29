import type { JoinPreview, JoinRow } from "./sync";

const STATUS_LABELS: Record<JoinRow["status"], string> = {
  new: "Added",
  duplicate: "Already there, skipped",
  similar: "Added, looks like one already there",
};

/** The entries another vault brings (first sync, received share), with what happens to each. */
export function JoinPreviewList({ preview }: { preview: JoinPreview }) {
  return (
    <ul className="join-preview">
      {preview.rows.map((row) => (
        <li key={row.id}>
          <span>
            {row.title || "(no title)"}
            {row.username && <span className="hint"> · {row.username}</span>}
            {row.group && <span className="hint"> · {row.group}</span>}
            {row.hasOtp && <span className="hint"> · 2FA</span>}
          </span>
          <span className={row.status === "similar" ? "code-error" : "hint"}>{STATUS_LABELS[row.status]}</span>
        </li>
      ))}
    </ul>
  );
}
