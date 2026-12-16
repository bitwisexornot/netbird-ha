// portal_test.mjs|infrastructure_files/native/dashboard/portal_test.mjs|rev 3.0.0

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { webcrypto } from "node:crypto";
import test from "node:test";
import assert from "node:assert/strict";

if (!["qemu", "kvm"].includes(execFileSync("systemd-detect-virt", ["--vm"], {encoding:"utf8"}).trim()) ||
    !readFileSync("/etc/os-release", "utf8").includes("VERSION_CODENAME=trixie"))
  throw new Error("Requires Debian Trixie QEMU");
if (!globalThis.crypto) globalThis.crypto = webcrypto;
const {Portal, hostMessage, waitForHostRuntime} = await import(pathToFileURL(process.argv[2]));

test("Go startup waits across a yield until both browser bindings exist", async () => {
  const runtime = new Promise(() => {});
  let checks = 0;
  await waitForHostRuntime(runtime, () => ++checks === 3);
  assert.equal(checks, 3);
});

test("An early exit or a missing binding cannot open a temporary peer", async () => {
  for (const life of [() => Promise.resolve(), () => Promise.reject(new Error("internal"))]) {
    await assert.rejects(waitForHostRuntime(life(), () => true), /runtime failed to start/);
  }
  await assert.rejects(waitForHostRuntime(new Promise(() => {}), () => false, 10),
                       /runtime failed to start/);
});

test("Host diagnostics expose only reviewed messages", () => {
  assert.equal(hostMessage(new Error("Host access denied."), true), "Host access denied.");
  for (const ready of [false, true]) {
    assert.doesNotMatch(hostMessage(new Error("internal session details"), ready), /internal/);
  }
});
const origin = "https://console.example";
globalThis.window = { location: { origin } };
const response = (object, status = 200) =>
  new Response(JSON.stringify(object), {status, headers: {"Content-Type":"application/json"}});
const issue = (serial, claims = {}) => {
  const data = {sub:"operator", aud:"netbranch-dashboard", jti:serial,
    exp:Math.floor(Date.now()/1000)+70, ...claims};
  return {access_token:"fixture." + Buffer.from(JSON.stringify(data)).toString("base64url") + ".fixture",
    token_type:"Bearer", expires_in:90};
};

function setup(t, handle) {
  let ended = [];
  let calls = [];
  const owner = new Portal(origin, reason => ended.push(reason));
  t.after(() => owner.clear("test cleanup"));
  globalThis.fetch = async (url, init) => {
    const destination = new URL(url);
    assert.equal(destination.origin, origin);
    assert.equal(init.redirect, "error");
    assert.equal(init.credentials, "omit");
    assert.equal(init.cache, "no-store");
    assert.equal(init.mode, "same-origin");
    calls.push(destination.pathname);
    return handle(destination.pathname, init);
  };
  return {owner, calls, ended};
}

test("entry rejection, UTF-8 size and leading zeroes", async t => {
  const {owner,calls} = setup(t, (path, init) => {
    assert.equal(init.headers.Authorization, undefined);
    assert.equal(JSON.parse(init.body).totp, "001");
    return response({error:"mfa_invalid"},401);
  });
  await assert.rejects(owner.login("é".repeat(129),"x","001"));
  await assert.rejects(owner.login("x","é".repeat(513),"001"));
  await assert.rejects(owner.login("x","x","1X"));
  await assert.rejects(owner.login("x","x","001"), /Verification failed/);
  assert.deepEqual(calls, ["/session"]);
});

test("expiry and wrong-audience replies fail closed", async t => {
  for (const claims of [{aud:"netbranch-cli"}, {exp:1}]) {
    const {owner} = setup(t, () => response(issue("one",claims)));
    await assert.rejects(owner.login("x","x",""));
    await assert.rejects(owner.api(origin+"/api/users/current"));
  }
});

test("coalesced renewal, late read, no API credential on unapproved routes", async t => {
  const first=issue("one"), next=issue("two");
  let unblock;
  const {owner,calls} = setup(t, (path,init) => {
    switch (path) {
    case "/session": return response(first);
    case "/session/token":
      assert.equal(init.body, undefined);
      assert.ok(init.headers.Authorization === "Bearer " + first.access_token);
      return new Promise(resolve => {unblock=()=>resolve(response(next))});
    default:
      if (init.headers.Authorization === "Bearer " + first.access_token) return response({},401);
      assert.ok(init.headers.Authorization === "Bearer " + next.access_token);
      return response({});
    }
  });
  await owner.login("x","x","");
  assert.ok(owner.remaining() > 0 && owner.remaining() < 70000);
  for (const url of ["https://other.example/api/users",origin+"/session",origin+"/api/../session",
                     origin+"/api/mcp",origin+"/api/identity-providers"])
    await assert.rejects(owner.api(url));
  const crossing=owner.api(origin+"/api/users");
  const pending=owner.rotate();
  assert.equal(owner.rotate(),pending);
  const later=owner.api(origin+"/api/peers");
  unblock();
  await pending;
  assert.equal((await crossing).status,200);
  assert.equal((await later).status,200);
  assert.equal(calls.filter(p=>p==="/session/token").length,1);
  assert.equal(calls.filter(p=>p==="/api/users").length,2);
});

test("write uncertainty retains operation identity without automatic replay", async t => {
  let id;
  const {owner,calls}=setup(t,(path,init)=>{
    if(path==="/session") return response(issue("one"));
    id=init.headers["X-Request-ID"];
    return response({},503);
  });
  await owner.login("x","x","");
  await assert.rejects(owner.api(origin+"/api/peers",{method:"PUT",body:"{}"}),
    error=>Boolean(id) && error.message.includes(id));
  await assert.rejects(owner.api(origin+"/api/other",{method:"POST",body:"{}"}),
    error=>Boolean(id) && error.message.includes(id));
  assert.deepEqual(calls,["/session","/api/peers"]);
});

test("lost rotation followed by sign-out never writes the previous bearer", async t => {
  const {owner,calls,ended}=setup(t,path=>
    path==="/session" ? response(issue("one")) : response({error:"outcome_unknown"},503));
  await owner.login("x","x","");
  const pending=owner.rotate();
  const exiting=owner.logout();
  await assert.rejects(pending);
  await exiting;
  assert.deepEqual(calls,["/session","/session/token"]);
  assert.equal(ended.length,1);
  assert.match(ended[0],/unconfirmed/);
});

test("late replies cannot restore a closed owner", async t => {
  let unblock;
  const {owner,calls,ended}=setup(t,()=>new Promise(resolve=>{unblock=()=>resolve(response(issue("one")))}));
  const pending=owner.login("x","x","");
  owner.clear("closed");
  unblock();
  await assert.rejects(pending);
  await assert.rejects(owner.api(origin+"/api/peers"));
  assert.deepEqual(calls,["/session"]);
  assert.deepEqual(ended,["closed"]);
});

test("concurrent login cannot start a second generation", async t => {
  let resolve;
  const {owner,calls}=setup(t,()=>new Promise(done=>{resolve=done}));
  const attempt=owner.login("a","b","000000");
  await assert.rejects(owner.login("a","b","000000"));
  resolve(response(issue("one")));
  await attempt;
  assert.deepEqual(calls,["/session"]);
});

test("owner confirmation retires the prior session and limits administration", async t => {
  globalThis.document = { hidden: false };
  t.after(() => { delete globalThis.document; });
  const before = issue("operator-1");
  const after = issue("operator-2");
  let logins = 0;
  const {owner,calls}=setup(t,(path,init)=>{
    if(path==="/session") {
      if (logins) assert.equal(JSON.parse(init.body).mcp_stop_sha256, "a".repeat(64));
      return response(++logins === 1 ? before : after);
    }
    if(path==="/session/logout"){
      assert.equal(init.headers.Authorization, "Bearer "+before.access_token);
      return response({revoked:true});
    }
    assert.equal(path,"/api/mcp-admin");
    assert.equal(init.headers.Authorization,"Bearer "+after.access_token);
    assert.ok(init.headers["X-Request-ID"]);
    return new Response(null,{status:204});
  });
  await owner.login("user","pw","001234");
  await assert.rejects(owner.confirm("user","pw","","a".repeat(64)));
  const pending = owner.confirm("user","pw","002345","a".repeat(64));
  await assert.rejects(owner.confirm("user","pw","002345","a".repeat(64)));
  await pending;
  for(const path of ["/api/mcp", "/api/mcp-admin/export", "/api/mcp-admin?op=export"])
    await assert.rejects(owner.api(origin+path));
  await assert.rejects(owner.api(origin+"/api/mcp-admin",{method:"DELETE"}));
  await owner.api(origin+"/api/mcp-admin",{method:"POST",body:"{}"});
  assert.deepEqual(calls,["/session","/session/logout","/session","/api/mcp-admin"]);
});

test("owner mismatch or hidden reauthentication clears the local authority", async t => {
  t.after(() => { delete globalThis.document; });
  for(const hidden of [false,true]){
    globalThis.document = {hidden};
    let n=0;
    const {owner,calls,ended}=setup(t,path=>path==="/session/logout"?
      response({revoked:true}):response(issue(String(++n),{sub:String(n)})));
    await owner.login("user","pw","123456");
    await assert.rejects(owner.confirm("user","pw","123456","a".repeat(64)));
    await assert.rejects(owner.api(origin+"/api/mcp-admin"));
    assert.equal(ended.length,1);
    assert.equal(calls.length,hidden?2:3);
  }
});

test("the owner receipt selector is forwarded only on its exact authenticated read", async t => {
  const {owner}=setup(t,(path,init)=>{
    if(path==="/session") return response(issue("new"));
    const read = path==="/api/mcp-admin" && init.method==="GET";
    assert.equal(init.headers["X-MCP-Stop-Only"],read?"1":undefined);
    assert.equal(init.headers["X-Untrusted"],undefined);
    return response({});
  });
  await owner.login("u","p","002345");
  const headers={"X-MCP-Stop-Only":"1","X-Untrusted":"ignored"};
  await owner.api(origin+"/api/mcp-admin",{headers});
  await owner.api(origin+"/api/mcp-admin",{headers,method:"POST",body:"{}"});
  await owner.api(origin+"/api/users",{headers});
});

test("stop UUID survives response loss and cannot override unrelated operations", async t => {
  const id = crypto.randomUUID();
  const {owner,calls}=setup(t,(path,init)=>{
    if(path==="/session") return response(issue("owner"));
    if(path==="/api/mcp-admin") {
      assert.equal(init.headers["X-Request-ID"],id);
      throw new Error("reply lost");
    }
    assert.notEqual(init.headers["X-Request-ID"],id);
    return response({});
  });
  await owner.login("u","p","002345");
  const request={method:"POST",headers:{"X-Request-ID":id},body:"{}"};
  await owner.api(origin+"/api/users",request);
  await assert.rejects(owner.api(origin+"/api/mcp-admin",{...request,headers:{"X-Request-ID":"wrong"}}));
  await assert.rejects(owner.api(origin+"/api/mcp-admin",request),new RegExp(id));
  await assert.rejects(owner.api(origin+"/api/mcp-admin",request),new RegExp(id));
  assert.deepEqual(calls,["/session","/api/users","/api/mcp-admin"]);
});

test("temporary host access confines one generation to a peer and one protocol", async t => {
  const active=issue("browser", {iat:Math.floor(Date.now()/1000)-1});
  const target=Buffer.alloc(32, 1).toString("base64");
  const session=Buffer.alloc(32, 2).toString("base64");
  const keys={privateKey:"private",publicKey:"public"};
  const credentials=[];
  const requests=[];
  const {owner,calls}=setup(t,(path,init)=>{
    if(path==="/session") return response(active);
    assert.equal(path,"/api/peers/target/temporary-access");
    assert.equal(init.method,"POST");
    assert.ok(init.headers.Authorization==="Bearer "+active.access_token);
    requests.push(JSON.parse(init.body));
    return response({target_pub_key:target});
  });
  window.location.pathname="/peer/ssh";
  window.NetBranchClient=async options=>{
    credentials.push(options);
    return {start:async()=>{},stop:async()=>{}};
  };
  t.after(()=>{delete window.NetBranchClient;delete window.location.pathname;});
  await owner.login("user","pw","000001");
  for (const rule of ["tcp/22","netbranch-ssh/22022","netbranch-vnc/5900","netbranch-rdp/3389"])
    await assert.rejects(owner.startHost("target",rule,keys));
  await assert.rejects(owner.startHost("target","netbranch-ssh/22",keys,session));
  await assert.rejects(owner.startHost("../target","netbranch-ssh/22",keys));
  await owner.startHost("target","netbranch-ssh/22",keys);
  window.location.pathname="/peer/vnc";
  await assert.rejects(owner.startHost("target","netbranch-vnc/5900",keys));
  await owner.startHost("target","netbranch-vnc/5900",keys,session);
  assert.equal(calls.length,3);
  assert.deepEqual(requests,[
    {name:"dashboard-browser",wg_pub_key:"public",rules:["netbranch-ssh/22"]},
    {name:"dashboard-browser",wg_pub_key:"public",rules:["netbranch-vnc/5900"],session_pub_key:session},
  ]);
  assert.equal(credentials.length,2);
  assert.ok(credentials.every(c=>c.managementURL===origin && c.jwtToken===active.access_token && c.privateKey===keys.privateKey));
});
