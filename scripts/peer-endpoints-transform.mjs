#!/usr/bin/env node
// Build-time transform for a freshly regenerated peer bundle: replaces the
// built-in account API and signal endpoint literals with lookups of the
// deployment configuration the host passes in the environment
// (STOA_OPENBOT_API_URL, STOA_OPENBOT_SIGNAL_URL), so the bundle carries no
// built-in endpoints. Matching is by structure only (an https:// literal
// declaration directly followed by a wss:// literal declaration), never by
// host name. Fails loudly unless every expected substitution is made exactly
// once. A bundle that already carries the marker is left unchanged.
//
// Usage: node scripts/peer-endpoints-transform.mjs [path/to/openbot-peer.mjs]
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const MARKER = 'LOCAL PATCH (Stoa local patch): the account API and signal endpoints';

export function transform(src) {
  if (src.includes(MARKER)) return { out: src, changed: false };

  const decl = /^var (\w+) = "https:\/\/[^"\s]+";\nvar (\w+) = "wss:\/\/[^"\s]+";\n/gm;
  const found = [...src.matchAll(decl)];
  if (found.length !== 1) {
    throw new Error(`expected exactly 1 endpoint declaration pair, found ${found.length}`);
  }
  const [m, account, signal] = found[0];
  const helper = `// ${MARKER} are
// deployment configuration, passed by the host process in the environment
// at runtime. There are no built-in defaults; a call without them is
// refused. Applied by scripts/peer-endpoints-transform.mjs.
function configuredEndpoint(name, protocol) {
  let url;
  try {
    url = new URL(process.env[name] ?? "");
  } catch {
    throw new Refusal("endpoint_not_configured");
  }
  if (url.protocol !== protocol || url.username || url.password || url.hash)
    throw new Refusal("endpoint_not_configured");
  return process.env[name];
}
var ${account} = () => configuredEndpoint("STOA_OPENBOT_API_URL", "https:").replace(/\\/+$/, "");
var ${signal} = () => configuredEndpoint("STOA_OPENBOT_SIGNAL_URL", "wss:");
`;
  const start = found[0].index;
  let head = src.slice(0, start);
  let tail = src.slice(start + m.length);

  const once = (label, from, to) => {
    const n = tail.split(from).length - 1;
    if (n !== 1) throw new Error(`expected exactly 1 substitution for ${label}, found ${n}`);
    tail = tail.replace(from, () => to);
  };
  once('signal check', `bootstrap.signalUrl !== ${signal})`, `bootstrap.signalUrl !== ${signal}())`);
  once('api url', `apiUrl: ${account},`, `apiUrl: ${account}(),`);
  once('origin check', `new URL(url).origin !== ${account})`, `new URL(url).origin !== new URL(${account}()).origin)`);
  once('self-test default', `if (input === "self-test") {\n`,
    `if (input === "self-test") {\n    process.env.STOA_OPENBOT_API_URL ??= "https://self-test.invalid";\n`);

  return { out: head + helper + tail, changed: true };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const file = process.argv[2] ?? path.join(here, '..', 'peer', 'openbot-peer.mjs');
  const { out, changed } = transform(readFileSync(file, 'utf8'));
  if (changed) writeFileSync(file, out);
  console.log(changed ? `peer endpoints transformed: ${file}` : `peer endpoints already transformed: ${file}`);
}
