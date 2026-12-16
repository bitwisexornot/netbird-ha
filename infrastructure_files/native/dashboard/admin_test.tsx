// admin_test.tsx|infrastructure_files/native/dashboard/admin_test.tsx|rev 4.0.0
// Standalone browser fixture. The live React settings component and Radix
// tab run against an in-memory session double. Never include in the export.
import * as Tabs from "@radix-ui/react-tabs";
import React from "react";
import {createRoot} from "react-dom/client";
import MCPAdmin from "./src/modules/settings/MCPAdmin";

let confirms = 0, writes = 0, reads = 0, phase = "fresh", receipts = 0;
let operation = "";
const unrelated = "12345678-a123-4321-8891-000000000001";
const proof = crypto.randomUUID();
const report = (name: string) => fetch("/" + name, {method:"POST"});
const require = (value: any) => { if (!value) throw new Error(); };
const wait = async (test: () => any) => {
  for(let i=0; i<200; i++) {
    if (test()) return;
    await new Promise(resolve=>setTimeout(resolve,50));
  }
  throw new Error();
};

const api = async (endpoint:string, init:any) => {
  require(endpoint === location.origin+"/api/mcp-admin");
  if (init.method === "POST") {
    require(init.body === JSON.stringify({accountID:"sample", profileSHA256:"1".repeat(64)}));
    writes++;
    operation = init.headers["X-Request-ID"];
    require(/^[a-f0-9-]{36}$/.test(operation));
    if (phase==="lost") {phase="stale"; throw new Error(proof);}
    phase="stopped";
    return new Response(null, {status:204});
  }
  if (init.headers?.["X-MCP-Stop-Only"] === "1") {
    receipts++;
    const stopped = ["stopped","crossed","other","actor"].includes(phase);
    return Response.json({accountID:"sample",profileSHA256:(["moved","stopped"].includes(phase)?"2":"1").repeat(64),
      recordedProfileSHA256:stopped ? (phase==="crossed"?"3":"1").repeat(64) : "",
      recordedByViewer:stopped && phase!=="actor",
      suspendedAt:stopped ? Math.floor(Date.now()/1000)-5 : 0,
      operationID:stopped ? phase==="other" ? unrelated : operation : ""});
  }
  reads++;
  if (["stale","stopped","crossed","other","actor"].includes(phase)) return new Response(null,{status:503});
  if (phase==="denied") return new Response(null, {status:403});
  const now = Math.floor(Date.now()/1000);
  return Response.json({accountID:phase==="switched"?"other":"sample",profileSHA256:"1".repeat(64),
    catalogSHA256:"2".repeat(64),mode:1,tools:["list_peers"],sequence:"2",epoch:"1",
    issuedAt:now-2,expiresAt:phase==="expired"?now-1:now+15,profileExpiry:now+20,
    suspendedAt:phase==="stopped"?now-5:0,localStop:false,secret:proof});
};

const confirm = async (u:string,p:string,c:string,intent:string) => {
  require(/^[a-f0-9]{64}$/.test(intent));
  require(u==="test" && p===proof && c==="123456");
  confirms++;
  await Promise.resolve();
};

export const useSession = () => ({api,confirm});

async function run(){
 const root = createRoot(document.getElementById("root")!);
 root.render(<Tabs.Root defaultValue="mcp-admin"><Tabs.List>
   <Tabs.Trigger value="mcp-admin">Settings</Tabs.Trigger>
 </Tabs.List><MCPAdmin accountID="sample"/></Tabs.Root>);
 const channel = new BroadcastChannel("mcp-admin-invalidate");
 const visible = () => !!document.querySelector("form");
 const refresh = async (next:string) => {
   const start=reads;
   phase=next;
   channel.postMessage("invalidate");
   await wait(()=>reads>start);
 };
 const submit = () => {
   const f = document.querySelector("form")!;
   f.querySelector("input[name=user]")!.focus();
   require(document.activeElement?.getAttribute("name")==="user");
   f.elements.namedItem("user").value="test";
   f.elements.namedItem("password").value=proof;
   f.elements.namedItem("code").value="123456";
   f.querySelector("input[type=checkbox]").checked=true;
   f.requestSubmit();
   f.dispatchEvent(new Event("submit",{bubbles:true,cancelable:true}));
   require(f.elements.namedItem("password").value==="");
 };
 await wait(visible);
 for(const state of ["denied","switched","expired"]){
   await refresh(state);
   await wait(()=>!visible() && !document.body.innerText.includes("list_peers"));
   await refresh("fresh");
   await wait(visible);
 }
 phase="moved";
 submit();
 await wait(()=>document.body.innerText.includes("Action canceled"));
 require(writes===0 && confirms===1 && receipts===1);
 await refresh("stale");
 await wait(()=>visible() && document.body.innerText.includes("Live tool status unavailable"));
 require(!document.body.innerText.includes("list_peers"));
 phase="lost";
 submit();
 await wait(()=>document.body.innerText.includes("Outcome unknown"));
 require(writes===1 && confirms===2);
 await wait(()=>operation && !visible() && document.body.innerText.includes("Submitted request: "+operation));
 for(const mismatch of ["crossed","other","actor"]){
   await refresh(mismatch);
   await wait(()=>document.body.innerText.includes("A different stop is recorded"));
   require(!visible() && !document.body.innerText.includes("list_peers"));
 }
 await refresh("stopped");
 await wait(()=>document.body.innerText.includes("Your suspension matches the recorded receipt."));
 require(document.body.innerText.includes("Recorded profile SHA-256: "+"1".repeat(64)));
 require(document.body.innerText.includes("Current profile SHA-256: "+"2".repeat(64)));
 require(document.body.innerText.includes("Suspended") && !document.body.innerText.includes("list_peers"));
 require(writes===1 && confirms===2);
 require(![document.documentElement.outerHTML,JSON.stringify(localStorage),
   JSON.stringify(sessionStorage),document.cookie].some(text=>text.includes(proof)));
 root.unmount();
 channel.close();
 await report("pass");
}
run().catch(()=>{
  console.error("Owner fixture check failed",phase,reads,receipts,confirms,writes);
  return report("fail");
});
