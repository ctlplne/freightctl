import { useRef, useState } from "react";
import { Api } from "./api";
import { operationKey } from "./crypto";
import { approvalPost } from "./onboarding-approvals";
import { asDeliveryChanged, type DeliveryListItem } from "./outbound-approvals-types";
import { ApiError } from "./types";

const refusalWords: Record<string, string> = {
  operation_state_conflict: "it is no longer held; refresh the list",
  revision_conflict: "it changed since this list was shown; refresh and try again",
  permission_denied: "your account may not decide it",
  not_found: "it no longer exists",
};

// Release or cancel several deliveries held after a restore together, as
// when a restore held many at once and the receivers have answered. Each is
// the ordinary release or cancellation of that delivery, naming the
// revision and definition the list showed, under its own key (reused only
// to retry the same decision); a refusal names that delivery and the others
// continue. The review lists every one first: releasing sends each again,
// so only those whose receiver does not already have the file belong in it.
export function BulkHeldDeliveries({
  api,
  selected,
  onClear,
  onDone,
}: {
  api: Api;
  selected: DeliveryListItem[];
  onClear: () => void;
  onDone: (notice: string) => void;
}) {
  const [reviewing, setReviewing] = useState<"" | "release" | "cancel">(""),
    [results, setResults] = useState<{ id: string; text: string }[]>([]),
    [busy, setBusy] = useState(false);
  const keys = useRef(new Map<string, string>());
  const count = `${selected.length} held ${selected.length === 1 ? "delivery" : "deliveries"}`;
  async function run(kind: "release" | "cancel") {
    setBusy(true);
    const out: { id: string; text: string }[] = [];
    let done = 0;
    for (const d of selected) {
      const body = { definition_hash: d.definition_hash, expected_revision: d.revision };
      const meaning = `${kind}:${d.id}:${JSON.stringify(body)}`;
      const key = keys.current.get(meaning) ?? operationKey();
      keys.current.set(meaning, key);
      try {
        await approvalPost(api, `${api.prefix}/outbound-deliveries/${d.id}/${kind}`, body, key, (v) =>
          asDeliveryChanged(v, d.id, d.revision, kind === "release" ? "queued" : "cancelled"),
        );
        done++;
        out.push({ id: d.id, text: kind === "release" ? "released and queued again" : "cancelled" });
      } catch (e) {
        const words = e instanceof ApiError ? refusalWords[e.code] : undefined;
        out.push({ id: d.id, text: `not changed: ${words ?? "the server refused it"}` });
      }
      setResults([...out]);
    }
    setBusy(false);
    setReviewing("");
    onDone(
      `${done} of ${count} ${kind === "release" ? "released and queued again" : "cancelled"}.` +
        (done < selected.length ? " The others are listed with why they were not changed." : ""),
    );
  }
  if (selected.length === 0 && results.length === 0) return null;
  return (
    <section aria-labelledby="held-bulk-heading">
      <h4 id="held-bulk-heading">Several held deliveries</h4>
      {selected.length > 0 && !reviewing && (
        <p>
          {count} selected.{" "}
          <button type="button" disabled={busy} onClick={() => setReviewing("release")}>
            Review releasing {count}
          </button>{" "}
          <button type="button" disabled={busy} onClick={() => setReviewing("cancel")}>
            Review cancelling {count}
          </button>{" "}
          <button type="button" disabled={busy} onClick={onClear}>
            Clear selection
          </button>
        </p>
      )}
      {reviewing && (
        <div role="group" aria-labelledby="held-bulk-review">
          <p id="held-bulk-review">
            {reviewing === "release"
              ? `Release ${count}: each is queued again and sent once its dispatch approval checks pass. Release only those whose receiver does not already have this file.`
              : `Cancel ${count}: nothing more is sent for any of them. A receiver may already hold a file sent before the restore; cancelling does not undo that.`}
          </p>
          <ul>
            {selected.map((d) => (
              <li key={d.id}>
                <code>{d.id}</code>: {d.effect.protocol} <code>{d.effect.address}</code>
                {d.effect.final_path && (
                  <>
                    {" "}
                    <code>{d.effect.final_path}</code>
                  </>
                )}
              </li>
            ))}
          </ul>
          <button type="button" disabled={busy} onClick={() => void run(reviewing)}>
            {reviewing === "release" ? `Release ${count}` : `Cancel ${count}`}
          </button>{" "}
          <button type="button" disabled={busy} onClick={() => setReviewing("")}>
            Back
          </button>
        </div>
      )}
      {results.length > 0 && (
        <ul aria-label="Held delivery decisions" aria-live="polite">
          {results.map((r) => (
            <li key={r.id}>
              <code>{r.id}</code>: {r.text}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
