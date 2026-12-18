import { useEffect, useState } from "react";
import { Api } from "./api";
import { AttentionDigestForm } from "./attention-digest-form";
import { asAttentionDigestList, cadenceWords, durationWords, runWords, type AttentionDigest } from "./attention-digest-types";
import type { AttentionKind } from "./attention-types";
import { object } from "./types";

// The account's own attention digests: where its list is mailed, how often,
// and what the latest runs came to, with a way to stop one. An administrator
// or connections manager can also make one here, naming the operator's mail
// relay, as attention-digest-create does.
export function AttentionDigests({ api, refresh, sectionTitle, canMake }: { api: Api; refresh: number; sectionTitle: (kind: AttentionKind) => string; canMake: boolean }) {
  const [digests, setDigests] = useState<AttentionDigest[] | null>(null),
    [confirming, setConfirming] = useState(""),
    [notice, setNotice] = useState(""),
    [loads, setLoads] = useState(0);
  useEffect(() => {
    let live = true;
    api
      .request(`${api.prefix}/attention-digests`, {}, asAttentionDigestList)
      .then((d) => live && setDigests(d))
      .catch(() => live && setNotice("Your attention digests could not be read."));
    return () => {
      live = false;
    };
  }, [api, refresh, loads]);
  async function revoke(d: AttentionDigest) {
    try {
      await api.request(`${api.prefix}/attention-digests/${d.digest_id}/revoke`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }, (v) => object(v));
      setNotice(`Stopped mailing your list to ${d.to}.`);
    } catch {
      setNotice(`The digest to ${d.to} was not stopped.`);
    }
    setConfirming("");
    setLoads((v) => v + 1);
  }
  if (digests === null && !notice) return null;
  return (
    <section aria-labelledby="digests-title">
      <h3 id="digests-title">Mailed to you</h3>
      <p className="help">
        An attention digest mails this list to you on a cadence, as counts only: never names, labels or file contents.{" "}
        {canMake ? "Set one up below with your operator's relay settings, or with attention-digest-create." : "An administrator or connections manager sets one up."}
      </p>
      {notice && <p role="status">{notice}</p>}
      {digests && digests.length === 0 && <p>No attention digest mails this list.</p>}
      {digests && digests.length > 0 && (
        <table aria-label="Attention digests">
          <thead>
            <tr>
              <th scope="col">Mailed to</th>
              <th scope="col">How often</th>
              <th scope="col">Latest</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody>
            {digests.map((d) => (
              <tr key={d.digest_id}>
                <td>{d.to}</td>
                <td>
                  {d.state === "revoked" ? (
                    "stopped"
                  ) : (
                    <>
                      <span>{`${cadenceWords(d.every_seconds)}, looking ${durationWords(d.horizon_seconds)} ahead; next ${d.next_due_at.slice(0, 16).replace("T", " ")} UTC`}</span>
                      <br />
                      <span>{d.sections ? `Only: ${d.sections.map(sectionTitle).join("; ")}` : "Every section you can read"}</span>
                    </>
                  )}
                </td>
                <td>{d.recent_runs[0] ? runWords(d.recent_runs[0]) : "not run yet"}</td>
                <td>
                  {d.state === "active" && confirming !== d.digest_id && (
                    <button type="button" onClick={() => setConfirming(d.digest_id)} aria-label={`Stop mailing to ${d.to}`}>
                      Stop
                    </button>
                  )}
                  {confirming === d.digest_id && (
                    <span role="group" aria-label={`Confirm stopping the digest to ${d.to}`}>
                      Stop mailing your list to {d.to}? <button type="button" className="primary" onClick={() => void revoke(d)}>Stop mailing</button>{" "}
                      <button type="button" className="quiet" onClick={() => setConfirming("")}>Keep</button>
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canMake && (
        <AttentionDigestForm
          api={api}
          sectionTitle={sectionTitle}
          onMade={(_, message) => {
            setNotice(message);
            setLoads((v) => v + 1);
          }}
        />
      )}
    </section>
  );
}
