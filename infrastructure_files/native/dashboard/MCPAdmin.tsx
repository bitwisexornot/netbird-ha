// MCPAdmin.tsx|infrastructure_files/native/dashboard/MCPAdmin.tsx|rev 4.0.0
import * as Tabs from "@radix-ui/react-tabs";
import React, { FormEvent, useEffect, useRef, useState } from "react";
import { useSession } from "@/auth/Session";

type Status = {
  accountID: string;
  profileSHA256: string;
  catalogSHA256: string;
  mode: number;
  tools: string[];
  sequence: string;
  epoch: string;
  issuedAt: number;
  expiresAt: number;
  profileExpiry: number;
  suspendedAt: number;
  localStop: boolean;
};

const iso = (s: number) => new Date(s * 1000).toISOString();
const digest = /^[a-f0-9]{64}$/;
function valid(s: Status, accountID: string): boolean {
  // Never render provider text, arbitrary JSON, account identifiers or secrets.
  return s.accountID === accountID && digest.test(s.profileSHA256) &&
    digest.test(s.catalogSHA256) && [1, 2].includes(s.mode) &&
    typeof s.localStop === "boolean" && /^[1-9]\d*$/.test(s.epoch) &&
    (s.localStop ? s.sequence === "0" : /^[1-9]\d*$/.test(s.sequence)) && Array.isArray(s.tools) &&
    s.tools.length > 0 && s.tools.length <= 64 &&
    s.tools.every((x) => typeof x === "string" && /^[a-z_]{1,64}$/.test(x)) &&
    [s.issuedAt, s.expiresAt, s.profileExpiry, s.suspendedAt].every(
      (x) => Number.isSafeInteger(x) && x >= 0 && x < 1e11,
    ) && (s.localStop || (s.issuedAt <= Date.now() / 1000 && s.expiresAt > Date.now() / 1000)) &&
    s.profileExpiry > Date.now() / 1000;
}

type Receipt = Pick<Status, "accountID" | "profileSHA256" | "suspendedAt"> & {
  operationID: string;
  recordedProfileSHA256: string;
  recordedByViewer: boolean;
};
const operationID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
async function readReceipt(api: ReturnType<typeof useSession>["api"], accountID: string, signal: AbortSignal) {
  const reply = await api(location.origin + "/api/mcp-admin", {
    method: "GET", headers: { "X-MCP-Stop-Only": "1" }, signal,
  });
  if (reply.status !== 200) throw new Error();
  const value: Receipt = await reply.json();
  if (Object.keys(value).length !== 6 || value.accountID !== accountID ||
      typeof value.profileSHA256 !== "string" || !digest.test(value.profileSHA256) ||
      !Number.isSafeInteger(value.suspendedAt) || value.suspendedAt < 0 || value.suspendedAt >= 1e11 ||
      typeof value.operationID !== "string" ||
      typeof value.recordedProfileSHA256 !== "string" || typeof value.recordedByViewer !== "boolean" ||
      (value.suspendedAt
        ? !operationID.test(value.operationID) || !digest.test(value.recordedProfileSHA256)
        : value.operationID !== "" || value.recordedProfileSHA256 !== "" || value.recordedByViewer)) throw new Error();
  return value;
}

function Panel({ accountID }: Readonly<{ accountID: string }>) {
  const { api, confirm } = useSession();
  const [status, setStatus] = useState<Status>();
  const [receipt, setReceipt] = useState<Receipt>();
  const [notice, setNotice] = useState("Checking access…");
  const [outcome, setOutcome] = useState("");
  const [submission, setSubmission] = useState<{ id: string; profile: string }>();
  const [busy, setBusy] = useState(false);
  const active = useRef(false);
  const generation = useRef(0);
  const refresh = useRef(() => {});
  const channel = useRef<BroadcastChannel | null>(null);

  useEffect(() => {
    const updates = new BroadcastChannel("mcp-admin-invalidate");
    channel.current = updates;
    let request: AbortController | undefined;
    let expiry: ReturnType<typeof setTimeout> | undefined;
    const expire = () => {
      clearTimeout(expiry);
      setStatus(undefined);
      setReceipt(undefined);
      setNotice("Access unavailable or stale. Check enrollment and permissions.");
    };
    const invalidate = () => {
      generation.current++;
      request?.abort();
      request = undefined;
      expire();
    };
    const load = async () => {
      if (document.hidden || active.current || request) return;
      const current = new AbortController();
      request = current;
      try {
        const r = await api(location.origin + "/api/mcp-admin", {
          signal: AbortSignal.any([current.signal, AbortSignal.timeout(4000)]),
        });
        if (current.signal.aborted || document.hidden || active.current) return;
        if (r.status !== 200 && r.status !== 503) throw new Error();
        const value: Status | undefined = r.status === 200 ? await r.json() : undefined;
        if (r.status === 200 && (!value || !valid(value, accountID))) throw new Error();
        if (!value) setStatus(undefined);
        // The independent owner lookup projects no feed or grant state.
        const binding: Receipt = value && !value.suspendedAt
          ? {accountID, profileSHA256: value.profileSHA256, suspendedAt: 0, operationID: "", recordedProfileSHA256: "", recordedByViewer: false}
          : await readReceipt(api, accountID, AbortSignal.any([current.signal, AbortSignal.timeout(4000)]));
        if (current.signal.aborted || document.hidden || active.current) return;
        if (value && (value.profileSHA256 !== binding.profileSHA256 ||
            value.suspendedAt !== binding.suspendedAt || !valid(value, accountID))) throw new Error();
        clearTimeout(expiry);
        expiry = setTimeout(expire, value ? Math.min(7000,
          Math.min(value.profileExpiry, value.localStop ? value.profileExpiry : value.expiresAt) * 1000 - Date.now()) : 7000);
        setStatus(value);
        setReceipt(binding);
      } catch {
        if (!current.signal.aborted && !active.current) invalidate();
      } finally {
        if (request === current) request = undefined;
      }
    };
    const restart = () => { invalidate(); void load(); };
    refresh.current = restart;
    document.addEventListener("visibilitychange", restart);
    window.addEventListener("pagehide", invalidate);
    updates.onmessage = restart;
    const timer = setInterval(load, 4000);
    void load();
    return () => {
      generation.current++;
      request?.abort();
      updates.close();
      channel.current = null;
      refresh.current = () => {};
      clearInterval(timer);
      clearTimeout(expiry);
      document.removeEventListener("visibilitychange", restart);
      window.removeEventListener("pagehide", invalidate);
    };
  }, [api, accountID]);

  async function suspend(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (active.current || submission || !receipt || document.hidden || receipt.suspendedAt || receipt.accountID !== accountID) return;
    const data = new FormData(e.currentTarget);
    e.currentTarget.reset();
    const started = generation.current;
    active.current = true;
    setBusy(true);
    setOutcome("Confirming your identity…");
    let submitted = false;
    try {
      const id = crypto.randomUUID();
      const before = new TextEncoder().encode(
        ["netbird-ha/mcp/stop/v1", accountID, receipt.profileSHA256, id].join("\0")
      );
      const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", before));
      const intent = Array.from(bytes, b => b.toString(16).padStart(2,"0")).join("");
      if (generation.current !== started || document.hidden) throw new Error();
      const replacement = confirm(String(data.get("user")), String(data.get("password")), String(data.get("code")), intent);
      data.delete("password");
      data.delete("code");
      await replacement;
      if (generation.current !== started || document.hidden) throw new Error();
      // Expiry can hide a panel during a slow interactive replacement.
      // Only a newly authorized binding for the same commitment can proceed.
      const checked = await readReceipt(api, accountID, AbortSignal.timeout(5000));
      if (generation.current !== started || document.hidden || checked.suspendedAt ||
          checked.profileSHA256 !== receipt.profileSHA256) throw new Error();
      setSubmission({id, profile: checked.profileSHA256});
      submitted = true;
      const reply = await api(location.origin + "/api/mcp-admin", {
        method: "POST",
        headers: { "X-Request-ID": id },
        body: JSON.stringify({ accountID, profileSHA256: checked.profileSHA256 }),
      });
      if (reply.status === 409) {
        setOutcome("Conflicting operation. Check the original stop record.");
      } else {
        if (reply.status !== 204) throw new Error();
        setOutcome("Request acknowledged. Verify the stop receipt.");
      }
    } catch {
      setOutcome(submitted
        ? "Outcome unknown. Check the stop record before taking further action."
        : "Action canceled. Refresh your session and check the current status.");
    } finally {
      active.current = false;
      setBusy(false);
      if (submitted) channel.current?.postMessage("invalidate");
      refresh.current();
    }
  }

  const s = status;
  const matched = submission && receipt?.suspendedAt && receipt.recordedByViewer &&
    receipt.operationID === submission.id && receipt.recordedProfileSHA256 === submission.profile;
  return (
    <section aria-label="MCP access" className="space-y-4 p-4 text-sm">
      <h2 className="text-lg font-medium">Management tools</h2>
      <p role="status">{submission && receipt?.suspendedAt
        ? matched ? "Your suspension matches the recorded receipt." : "A different stop is recorded. Your request is unconfirmed."
        : outcome}</p>
      {!receipt ? <p>{notice}</p> : (
        <>
          {!s ? <p>Live tool status unavailable. Only the account stop record and emergency suspension are available.</p> :
          <dl className="grid grid-cols-2 gap-3">
            <dt>Effective mode</dt>
            <dd>{s.suspendedAt || s.localStop ? "Suspended" : s.mode === 1 ? "Read only" : "Read only with operations"}</dd>
            <dt>Approved tools</dt><dd>{s.tools.join(", ")}</dd>
            <dt>Catalog SHA-256</dt><dd className="break-all">{s.catalogSHA256}</dd>
            <dt>Profile expiry</dt><dd>{iso(s.profileExpiry)}</dd>
            <dt>Epoch / accepted checkpoint</dt><dd>{s.epoch} / {s.sequence}</dd>
            <dt>Checkpoint issued / expires</dt><dd>{s.localStop ? "Local lock active" : iso(s.issuedAt) + " / " + iso(s.expiresAt)}</dd>
            <dt>Requests per minute</dt><dd>60 per client, 240 across the cluster</dd>
            <dt>Changes and reviews</dt><dd>Mutations disabled. Review grants with the issuer.</dd>
          </dl>}
          <p className="break-all">Current profile SHA-256: {receipt.profileSHA256}</p>
          {submission && <p className="break-all">Submitted request: {submission.id} · Profile SHA-256: {submission.profile}</p>}
          <p>Account stop record: {receipt.suspendedAt
            ? "Suspended " + iso(receipt.suspendedAt) + " · " + receipt.operationID
            : "No stop recorded"}</p>
          {!!receipt.suspendedAt && (
            <p className="break-all">Recorded profile SHA-256: {receipt.recordedProfileSHA256}
              {receipt.recordedProfileSHA256 !== receipt.profileSHA256 && " · The original stop survives profile rotation."}
            </p>
          )}
          {!receipt.suspendedAt && !submission && (
            <form key={receipt.profileSHA256} autoComplete="off" className="grid gap-3" onSubmit={suspend}>
              <h3 className="font-medium">Emergency suspension</h3>
              <p>Stop MCP for this account on all replicas. This is permanent. Confirm the displayed profile with a fresh code. The approval is valid for up to 60 seconds.</p>
              <label>Username <input className="rounded bg-neutral-800 p-2" name="user" autoComplete="off" required maxLength={256} /></label>
              <label>Password <input className="rounded bg-neutral-800 p-2" type="password" name="password" autoComplete="off" required maxLength={1024} /></label>
              <label>Current code <input className="rounded bg-neutral-800 p-2" type="password" name="code" inputMode="numeric" autoComplete="off" required pattern="[0-9]{6,10}" maxLength={10} /></label>
              <label><input type="checkbox" required /> I understand that this stops tools for everyone on this account.</label>
              <button disabled={busy} className="rounded bg-red-800 p-2 text-white focus-visible:outline">
                Suspend MCP for this account
              </button>
            </form>
          )}
        </>
      )}
    </section>
  );
}

export default function MCPAdmin(props: Readonly<{ accountID: string }>) {
  return <Tabs.Content value="mcp-admin"><Panel {...props} /></Tabs.Content>;
}
