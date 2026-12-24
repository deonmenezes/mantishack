"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const readline = require("node:readline");

// The server keeps its event log relative to its own file, so each test runs a
// copy in a temp directory and never touches the real .codex/findings log.
async function startServer(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mantis-findings-"));
  const servers = path.join(root, "mcp-servers");
  for (const file of ["findings/server.js", "lib/mcp_stdio.js"]) {
    const dest = path.join(servers, file);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.join(__dirname, "..", file), dest);
  }
  const child = spawn(
    process.execPath,
    [path.join(servers, "findings", "server.js")],
    { stdio: ["pipe", "pipe", "inherit"] },
  );
  t.after(async () => {
    const closed = new Promise((resolve) => child.once("close", resolve));
    child.kill();
    await closed;
    fs.rmSync(root, { recursive: true, force: true });
  });

  const pending = new Map();
  readline.createInterface({ input: child.stdout }).on("line", (line) => {
    const message = JSON.parse(line);
    pending.get(message.id)?.(message);
    pending.delete(message.id);
  });

  let nextId = 1;
  const request = (method, params) =>
    new Promise((resolve) => {
      const id = nextId++;
      pending.set(id, resolve);
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`,
      );
    });

  await request("initialize", { protocolVersion: "2024-11-05" });
  return async (name, args) => {
    const { result, error } = await request("tools/call", {
      name,
      arguments: args,
    });
    if (error || result.isError) {
      return { error: error?.message ?? result.content[0].text };
    }
    return JSON.parse(result.content[0].text);
  };
}

async function createCandidate(call, extra = {}) {
  const { id } = await call("finding_create", {
    vuln_class: "sql-injection",
    claim: "request.args.id is concatenated into a query",
    ...extra,
  });
  return id;
}

const PROOF = "request.args.id reaches cursor.execute at app.py:42 unescaped";

test("a reachability_note is saved as evidence on the confirmed finding", async (t) => {
  const call = await startServer(t);
  const id = await createCandidate(call);
  await call("finding_update", {
    id,
    status: "confirmed",
    reachability_note: PROOF,
  });
  const finding = await call("finding_get", { id });
  assert.equal(finding.status, "confirmed");
  assert.deepEqual(finding.evidence, [{ kind: "reachability", note: PROOF }]);
});

test("attached evidence confirms, whether sent earlier or with the confirm", async (t) => {
  const call = await startServer(t);
  const evidence = [{ request_ref: "req-abc123" }];
  const earlier = await createCandidate(call, { evidence });
  const together = await createCandidate(call);
  await call("finding_update", { id: earlier, status: "confirmed" });
  await call("finding_update", { id: together, status: "confirmed", evidence });
  for (const id of [earlier, together]) {
    const finding = await call("finding_get", { id });
    assert.equal(finding.status, "confirmed");
    assert.deepEqual(finding.evidence, evidence);
  }
});

for (const [name, created, update] of [
  ["nothing", {}, {}],
  ["only a detection trace", { reasoning_trace_ref: "trace-123" }, {}],
  ["a blank note", {}, { reachability_note: "   " }],
  ["an empty evidence object", {}, { evidence: [{}] }],
  [
    "evidence with only blank values",
    {},
    { evidence: [{ ref: "", at: null }] },
  ],
  ["empty evidence attached at creation", { evidence: [{}] }, {}],
]) {
  test(`confirming with ${name} is refused and leaves a candidate`, async (t) => {
    const call = await startServer(t);
    const id = await createCandidate(call, created);
    const result = await call("finding_update", {
      id,
      status: "confirmed",
      ...update,
    });
    assert.match(result.error ?? "", /No proof -> no confirm/);
    assert.equal((await call("finding_get", { id })).status, "candidate");
  });
}

test("rejecting needs a reason that is not blank", async (t) => {
  const call = await startServer(t);
  const id = await createCandidate(call);
  const blank = await call("finding_update", {
    id,
    status: "rejected",
    rejected_reason: "  ",
  });
  assert.match(blank.error ?? "", /requires rejected_reason/);

  const reason = "query is parameterized at app.py:42";
  await call("finding_update", {
    id,
    status: "rejected",
    rejected_reason: reason,
  });
  const finding = await call("finding_get", { id });
  assert.equal(finding.status, "rejected");
  assert.equal(finding.rejected_reason, reason);
});
