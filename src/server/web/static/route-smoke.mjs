#!/usr/bin/env node
/**
 * SPA route smoke: every NAV entry must resolve to a view handler in app.js render().
 * Run: node src/server/web/static/route-smoke.mjs
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appPath = path.join(__dirname, "app.js");
const source = fs.readFileSync(appPath, "utf8");

function sliceConst(name) {
  const needle = `const ${name}`;
  const start = source.indexOf(needle);
  if (start < 0) throw new Error(`Missing ${name}`);
  const eq = source.indexOf("=", start);
  let i = source.indexOf("[", eq);
  if (i < 0) throw new Error(`No array for ${name}`);
  let depth = 0;
  for (let j = i; j < source.length; j++) {
    const ch = source[j];
    if (ch === "[") depth++;
    else if (ch === "]") {
      depth--;
      if (depth === 0) return source.slice(i, j + 1);
    }
  }
  throw new Error(`Unclosed array for ${name}`);
}

function navIdsFromGroups(block) {
  const ids = [];
  const re = /\[\s*"([^"]+)"\s*,\s*"[^"]*"/g;
  let m;
  while ((m = re.exec(block))) ids.push(m[1]);
  return ids;
}

function extractViewsKeys() {
  const anchor = source.indexOf("const views = {");
  if (anchor < 0) throw new Error("views map not found");
  const end = source.indexOf("\n    };", anchor);
  const block = source.slice(anchor, end < 0 ? anchor + 4000 : end);
  const keys = new Set();
  const re = /(?:"([^"]+)"|([a-z_][\w]*))\s*:\s*view\w+/g;
  let m;
  while ((m = re.exec(block))) keys.add(m[1] || m[2]);
  return keys;
}

/** Routes handled in render() before the views map (mirrors app.js). */
function specialResolver(route) {
  const parts = route.split("/");
  let r = parts[0];

  if (r === "kopie") return true;
  if ((r === "agenci" || r === "computers") && parts[1]) return true;

  if (r === "helpdesk") {
    if (parts[1] === "tickety" && parts[2]) return true;
    if (parts[1] === "kb" && parts[2]) return true;
    if (parts[1] === "chat" && parts[2]) return true;
    const sub = parts[1] ? `helpdesk/${parts[1]}` : "helpdesk";
    return sub;
  }

  if (r === "inventory") {
    if (parts[1] === "dystrybucja" || parts[1] === "offline" || !parts[1]) return true;
  }
  if (r === "skrypty") return true;
  if (r === "network" && !parts[1]) return true;
  if (r === "alarmowanie" && !parts[1]) return true;

  if (r === "users") {
    if (!parts[1]) return "users"; // redirect → viewHostUsers via podsumowanie bookmark
    const adOnly = new Set([
      "ad-connectors", "ad-tree", "ad-rsop", "productywnosc-trend",
      "smart-groups", "merge",
    ]);
    if (adOnly.has(parts[1])) return true;
    return "users";
  }

  if (r === "siec" && parts[1]) {
    const siec = new Set([
      "syslog", "traps", "port-maps", "netflow", "mib-browser", "snmpv3", "uptime-report",
      "mapy", "duplikaty",
    ]);
    if (siec.has(parts[1])) return true;
  }

  if (r === "platforma" && parts[1] === "profile-agentow") return true;
  if (r === "regulacje") return true;

  if (r === "assets" && parts[1] && parts[1] !== "new") return true;

  return null;
}

function resolves(route, viewsKeys) {
  const special = specialResolver(route);
  if (special === true) return { ok: true, via: "special" };
  const routeFull = route.split("?")[0];
  const r = routeFull.split("/")[0];
  const effective = typeof special === "string" ? special : routeFull;
  if (viewsKeys.has(effective)) return { ok: true, via: `views[${effective}]` };
  if (viewsKeys.has(r)) return { ok: true, via: `views[${r}]` };
  if (r === "helpdesk" || routeFull.startsWith("helpdesk/")) return { ok: true, via: "helpdesk fallback → viewHDTickets" };
  if (typeof special === "string" && viewsKeys.has(special)) return { ok: true, via: `views[${special}]` };
  return { ok: false };
}

const navBlocks = [
  ...navIdsFromGroups(sliceConst("NAV_GROUPS_OPS")),
  ...navIdsFromGroups(sliceConst("NAV_GROUPS_CLIENT")),
  ...navIdsFromGroups(sliceConst("NAV_ADMIN")),
];
const navIds = [...new Set(navBlocks)];
const viewsKeys = extractViewsKeys();

const missing = [];
for (const id of navIds) {
  const res = resolves(id, viewsKeys);
  if (!res.ok) missing.push(id);
}

// View keys that are not declared in NAV (informational).
const navSet = new Set(navIds);
const orphans = [...viewsKeys].filter((k) => !navSet.has(k)).sort();

console.log(`NAV routes: ${navIds.length}, views map keys: ${viewsKeys.size}`);
if (orphans.length) {
  console.log("Orphan view keys (no NAV id, may be dynamic/sub-routes):");
  for (const o of orphans) console.log(`  - ${o}`);
}
if (missing.length) {
  console.error("NAV routes without handler:");
  for (const m of missing) console.error(`  - ${m}`);
  process.exit(1);
}
console.log("OK — all NAV routes covered.");
process.exit(0);