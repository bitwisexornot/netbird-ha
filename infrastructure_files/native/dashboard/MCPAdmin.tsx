// MCPAdmin.tsx|infrastructure_files/native/dashboard/MCPAdmin.tsx|rev 3.0.0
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

function Panel({ accountID }: Readonly<{ accountID: string }>) {
  const { api, confirm } = useSession();
  const [status, setStatus] = useState<Status>();
  const [notice, setNotice] = useState("Checking access…");
  const [outcome, setOutcome] = useState("");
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
    const invalidate = () => {
      generation.current++;
      request?.abort();
      request = undefined;
      clearTimeout(expiry);
      setStatus(undefined);
      setNotice("Access unavailable or stale. Check enrollment and permissions.");
    };
    const load = async () => {
      if (document.hidden || active.current || request) return;
      const current = new AbortController();
      request = current;
      try {
        const r = await api(location.origin + "/api/mcp-admin", {
          signal: AbortSignal.any([current.signal, AbortSignal.timeout(4000)]),
        });
        if (r.status !== 200) throw new Error();
        const value: Status = await r.json();
        if (current.signal.aborted || document.hidden) return;
        if (!valid(value, accountID)) throw new Error();
        clearTimeout(expiry);
        expiry = setTimeout(invalidate, Math.min(7000,
          Math.min(value.profileExpiry, value.localStop ? value.profileExpiry : value.expiresAt) * 1000 - Date.now()));
        setStatus(value);
      } catch {
        if (!current.signal.aborted) invalidate();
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
    if (active.current || !status || document.hidden || status.suspendedAt ||
        !valid(status, accountID)) return;
    const data = new FormData(e.currentTarget);
    e.currentTarget.reset();
    const started = generation.current;
    active.current = true;
    setBusy(true);
    setOutcome("Confirming your identity…");
    let submitted = false;
    try {
      await confirm(String(data.get("user")), String(data.get("password")), String(data.get("code")));
      if (generation.current !== started || document.hidden || !valid(status, accountID)) throw new Error();
      submitted = true;
      const reply = await api(location.origin + "/api/mcp-admin", {
        method: "POST",
        body: JSON.stringify({ accountID, profileSHA256: status.profileSHA256 }),
      });
      if (reply.status !== 204) throw new Error();
      setOutcome("Suspension recorded. Check the latest status below.");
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
  return (
    <section aria-label="MCP access" className="space-y-4 p-4 text-sm">
      <h2 className="text-lg font-medium">Management tools</h2>
      <p role="status">{outcome}</p>
      {!s ? <p>{notice}</p> : (
        <>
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
            <dt>Account stop record</dt><dd>{s.suspendedAt ? iso(s.suspendedAt) : "No stop recorded"}</dd>
          </dl>
          {!s.suspendedAt && (
            <form key={s.profileSHA256} autoComplete="off" className="grid gap-3" onSubmit={suspend}>
              <h3 className="font-medium">Emergency suspension</h3>
              <p>Stop MCP for this account on all replicas. Recovery requires an operator. Sign in again to confirm.</p>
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
