import { asUpload, type Upload } from "./types";
import type { ExchangeSourceExpectation } from "./artifact-exchanges-types";

export function UploadTicket({
  upload,
  onReview,
}: {
  upload: Upload;
  onReview?: ((source: ExchangeSourceExpectation) => void) | undefined;
}) {
  let source: ExchangeSourceExpectation | null = null;
  try {
    const checked = asUpload(upload);
    if (
      checked.state === "completed" &&
      checked.file_id &&
      checked.committed_offset === checked.expected_size &&
      [
        "durable-local-integrity-only",
        "durable-held-pending-checks-and-release",
      ].includes(checked.acceptance ?? "")
    )
      source = {
        file_revision_id: checked.file_id,
        size_bytes: checked.expected_size,
        sha256: checked.expected_sha256,
      };
  } catch {
    /* Never turn an inconsistent ticket into a source selector. */
  }
  return (
    <section aria-label="Saved upload details">
      <dl className="facts">
        <dt>Upload state</dt>
        <dd>
          {upload.expired
            ? "Expired: nobody finished it in time, so its pieces were removed. Send the file again from the start."
            : upload.state}
        </dd>
        {upload.expires_at !== undefined && upload.state === "open" && (
          <>
            <dt>Expires</dt>
            <dd>
              {upload.expires_at}, unless it is finished before then. Its pieces
              are removed after that.
            </dd>
          </>
        )}
        <dt>Expected bytes</dt>
        <dd>{upload.expected_size}</dd>
        <dt>
          {upload.segment_size === undefined
            ? "Committed bytes"
            : "Received bytes"}
        </dt>
        <dd>{upload.committed_offset}</dd>
        {upload.segment_size !== undefined && (
          <>
            <dt>Accelerated session</dt>
            <dd>
              Segments of {upload.segment_size} bytes arrive in any order over
              parallel connections.{" "}
              {upload.state === "open" && (
                <>
                  Finish it from the sending machine with{" "}
                  <code>
                    freightctl accelerated-upload --resume {upload.id}
                  </code>
                  .
                </>
              )}
            </dd>
          </>
        )}
        <dt>Expected SHA-256</dt>
        <dd>
          <code>{upload.expected_sha256}</code>
        </dd>
        {upload.sftp_path && (
          <>
            <dt>SFTP transfer path</dt>
            <dd>
              <code>{upload.sftp_path}</code>
            </dd>
          </>
        )}
        {upload.ftps_path && (
          <>
            <dt>FTPS transfer path</dt>
            <dd>
              <code>{upload.ftps_path}</code>
            </dd>
          </>
        )}
        {upload.file_id && (
          <>
            <dt>Accepted file ID</dt>
            <dd>
              <code>{upload.file_id}</code>
            </dd>
          </>
        )}
        {upload.acceptance && (
          <>
            <dt>Acceptance</dt>
            <dd>
              {upload.acceptance === "durable-held-pending-checks-and-release"
                ? "Accepted and held for checks and release"
                : upload.acceptance}
            </dd>
          </>
        )}
      </dl>
      {upload.state === "open" && (upload.sftp_path || upload.ftps_path) && (
        <p className="help">
          Send the original complete file to its transfer path using your
          enrolled account and verified server identity. FTPS requires binary
          mode. After interruption, read the committed position and send the
          remaining bytes. Bytes after that position may need to be sent again.
          A full progress bar alone does not mean acceptance.
        </p>
      )}
      {upload.state === "completed" && (
        <p className="help">
          This is the server’s saved acceptance record, including its original
          file ID. If a transfer reply was lost, inspect this record before
          sending again. Required checks and release still control retrieval;
          acceptance does not prove delivery to a recipient.
        </p>
      )}
      {source && onReview && (
        <button
          type="button"
          className="secondary"
          onClick={() => onReview({ ...source! })}
        >
          Review accepted artifact
        </button>
      )}
    </section>
  );
}
