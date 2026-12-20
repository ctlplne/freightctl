import { useRef, useState } from "react";
import { Api } from "./api";
import {
  asAuditSegmentAnswer,
  auditSegmentsIndex,
  maxBrowserAuditExportBytes,
  nextAuditSegment,
  segmentFileName,
  ustar,
  type AuditSegmentAnswer,
  type AuditSegmentRequest,
} from "./audit-segments";
import { ApiError, type Session } from "./types";

// Exports the partner's signed audit records as one tar file, like copying a
// ledger a few numbered pages at a time into one envelope: each segment is
// requested over HTTPS, checked against the request that asked for it, and
// the segments and their index are saved together. Unpack the file with
// tar and check it with scripts/verify-audit-segments.py and the audit
// public key you keep separately.
export function AuditExport({ api, session }: { api: Api; session: Session }) {
  const [busy, setBusy] = useState(false),
    [progress, setProgress] = useState(""),
    [failure, setFailure] = useState(""),
    [saved, setSaved] = useState("");
  const live = useRef(true);
  async function start() {
    const tenant = session.identity.tenant_id,
      partner = session.identity.partner_id,
      encoder = new TextEncoder();
    setBusy(true);
    setFailure("");
    setSaved("");
    let request: AuditSegmentRequest = {
      export_id: crypto.randomUUID(),
      sequence: 1,
      after: null,
      prior_event_count: 0,
      previous_segment_sha256: "",
    };
    const answers: AuditSegmentAnswer[] = [],
      files: { name: string; bytes: Uint8Array }[] = [];
    let total = 0;
    try {
      for (;;) {
        const asked = request,
          answer = await api.request(
            `${api.prefix}/audit/export/segments`,
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(asked),
            },
            (v) => asAuditSegmentAnswer(v, asked, tenant, partner),
            60000,
            24 << 20,
          );
        const bytes = encoder.encode(JSON.stringify(answer.segment) + "\n");
        total += bytes.length;
        if (total > maxBrowserAuditExportBytes) {
          setFailure(
            "This history is larger than the browser can hold at once (64 MiB). Export it with audit-export-segments on the command line instead.",
          );
          return;
        }
        answers.push(answer);
        files.push({ name: segmentFileName(asked.sequence), bytes });
        if (live.current)
          setProgress(
            `Segment ${asked.sequence} signed; ${answers.reduce((n, a) => n + a.event_count, 0)} events so far.`,
          );
        if (answer.complete) break;
        request = nextAuditSegment(asked, answer);
      }
      files.push({
        name: "audit-segments.json",
        bytes: encoder.encode(
          auditSegmentsIndex(request.export_id, tenant, partner, answers),
        ),
      });
      const name = `audit-segments-${request.export_id}.tar`,
        url = URL.createObjectURL(
          new Blob([ustar(files)], { type: "application/x-tar" }),
        ),
        link = document.createElement("a");
      link.href = url;
      link.download = name;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      if (live.current)
        setSaved(
          `Saved ${name}: ${answers.length} signed segments, ${answers.reduce((n, a) => n + a.event_count, 0)} events.`,
        );
    } catch (e) {
      const code = e instanceof ApiError ? e.code : "";
      setFailure(
        code === "audit_signing_unconfigured"
          ? "Audit signing is not configured on this server. Its operator starts it with --audit-key-file."
          : code === "audit_late_event"
            ? "An action was recorded into a part of the history already exported. Export again from the start."
            : code === "audit_capacity_busy"
              ? "Another audit export is running on this server. Try again in a moment."
              : "The export stopped before it was complete; nothing was saved.",
      );
    } finally {
      if (live.current) setBusy(false);
    }
  }
  return (
    <section aria-labelledby="audit-export-heading">
      <h2 id="audit-export-heading">Export signed audit records</h2>
      <p>
        Saves every recorded action of this partner, signed by the server's
        audit key in numbered segments that each name the one before, as one
        tar file. Unpack it with tar and check it with
        scripts/verify-audit-segments.py and the audit public key you keep
        separately.
      </p>
      <button disabled={busy} onClick={() => void start()}>
        Export signed audit records
      </button>
      {progress && busy && <p role="status">{progress}</p>}
      {saved && <p role="status">{saved}</p>}
      {failure && <p role="alert">{failure}</p>}
    </section>
  );
}
