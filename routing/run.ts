import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdir, open, rename, rm, writeFile } from 'node:fs/promises';
import { BlockList, isIP } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';

import { isInterfaceName } from './interfaceName.ts';

import {
  accessPendingChain,
  accessPendingTable,
  bootstrapAccessChain,
  bootstrapTable,
  pendingPolicySnapshot,
  proxySources,
  usesByExit,
  requestSources,
  recoveryBarrierRevision,
  routingRequestMaxBytes,
  routingRequestSchema,
  routingRevision,
  sourceFamily,
  type RoutingRequest,
} from './policy.ts';
import {
  byMark,
  byTable,
  mark,
  proxyPorts,
  redirectTable,
  renderNft,
  renderSingBox,
  type InterfaceAddress,
} from './render.ts';

const inbox = '/policy';
const runtime = '/run/wg-routing';
const inbound = process.env.ROUTING_WG_INTERFACE ?? 'wg0';
const by = process.env.ROUTING_BY_INTERFACE ?? 'wg-by';
const dns = process.env.ROUTING_DNS_SERVER ?? '1.1.1.1';
if (![inbound, by].every(isInterfaceName) || inbound === by || !isIP(dns)) {
  throw new Error('Invalid deployment interfaces or DNS address');
}

function command(bin: string, args: string[], input?: string) {
  const result = spawnSync(bin, args, {
    encoding: 'utf8',
    input,
    timeout: 15000,
  });
  if (result.status !== 0) {
    throw new Error(
      bin +
        ' ' +
        args.join(' ') +
        ': ' +
        (result.stderr?.trim() || result.error?.message || 'failed')
    );
  }
  return result.stdout;
}

function addresses(device: string) {
  const [entry] = JSON.parse(
    command('ip', ['-j', 'address', 'show', 'dev', device])
  ) as { addr_info: InterfaceAddress[] }[];
  return (entry?.addr_info ?? []).map(({ family, local, prefixlen }) => ({
    family,
    local,
    prefixlen,
  }));
}

function verifySources(request: RoutingRequest, networks: InterfaceAddress[]) {
  const allowed = new BlockList();
  for (const address of networks) {
    if (address.local.toLowerCase().startsWith('fe80:')) continue;
    allowed.addSubnet(
      address.local,
      address.prefixlen,
      address.family === 'inet' ? 'ipv4' : 'ipv6'
    );
  }
  for (const source of requestSources(request)) {
    // Delegated prefixes are checked against the peer configuration by wg-easy.
    // The host addresses in old and new snapshots must still belong to wg0.
    if (source.includes('/')) continue;
    if (
      networks.some((address) => address.local === source) ||
      !allowed.check(source, sourceFamily(source) === 4 ? 'ipv4' : 'ipv6')
    ) {
      throw new Error(
        'An assigned source address is outside the WireGuard client networks'
      );
    }
  }
}

const routingFamilies = new Set<number>();
function ensureRouting(request: RoutingRequest) {
  const sources = proxySources(request);
  const usesBy = usesByExit(request);
  if (usesBy) addresses(by);

  for (const family of [4, 6]) {
    if (!sources.some((source) => sourceFamily(source) === family)) continue;
    const prefix = '-' + family;
    const all = family === 4 ? '0.0.0.0/0' : '::/0';
    if (!routingFamilies.has(family)) {
      for (const [priority, packetMark, table] of [
        ['18720', mark, redirectTable],
        ['18721', String(byMark), byTable],
      ]) {
        const existing = command('ip', [
          prefix,
          '-j',
          'rule',
          'show',
          'priority',
          priority,
        ]);
        if (!JSON.parse(existing).length) {
          command('ip', [
            prefix,
            'rule',
            'add',
            'priority',
            priority,
            'fwmark',
            packetMark,
            'lookup',
            table,
          ]);
        } else {
          const rules = JSON.parse(existing) as {
            fwmark?: string;
            table?: string | number;
          }[];
          if (
            rules.length !== 1 ||
            Number(rules[0]?.fwmark) !== Number(packetMark) ||
            Number(rules[0]?.table) !== Number(table)
          ) {
            throw new Error('The routing policy priorities are occupied');
          }
        }
      }
      command('ip', [
        prefix,
        'route',
        'replace',
        'local',
        all,
        'dev',
        'lo',
        'table',
        redirectTable,
      ]);
      routingFamilies.add(family);
    }
    if (usesBy) {
      command('ip', [
        prefix,
        'route',
        'replace',
        all,
        'dev',
        by,
        'table',
        byTable,
      ]);
    }
  }
}

let processBox: ChildProcess | undefined;
let applied: RoutingRequest | undefined;
let appliedNft: string | undefined;
let appliedNetworks: string | undefined;
let processed: string | undefined;
let retryAt = 0;
let closing = false;

function boxRunning() {
  return processBox?.exitCode === null && processBox.signalCode === null;
}

async function stopBox() {
  const child = processBox;
  processBox = undefined;
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null)
    return;
  const exited = new Promise<void>((resolve) =>
    child.once('exit', () => resolve())
  );
  child.kill();
  const stopped = await Promise.race([
    exited.then(() => true),
    sleep(2000).then(() => false),
  ]);
  if (!stopped) {
    child.kill('SIGKILL');
    await exited;
  }
}

function runtimePath(request: RoutingRequest) {
  return runtime + '/' + request.revision + '.json';
}

async function startBox(request: RoutingRequest) {
  const child = spawn('sing-box', ['run', '-c', runtimePath(request)], {
    stdio: 'inherit',
  });
  processBox = child;
  await new Promise<void>((resolve, reject) => {
    child.once('spawn', resolve);
    child.once('error', reject);
  });

  const sources = proxySources(request);
  const ports = ([4, 6] as const)
    .filter((family) =>
      sources.some((source) => sourceFamily(source) === family)
    )
    .map((family) => proxyPorts[family]);
  for (let attempt = 0; attempt < 40; attempt++) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error('sing-box stopped during startup');
    }
    const owned = command('ss', ['-H', '-lnptu'])
      .split('\n')
      .filter((line) => line.includes('pid=' + child.pid + ','))
      .map((line) => line.split(/\s+/));
    if (
      ports.every((port) =>
        ['tcp', 'udp'].every((protocol) =>
          owned.some(
            (socket) =>
              socket[0] === protocol && socket[4]?.endsWith(':' + port)
          )
        )
      )
    )
      return;
    await sleep(100);
  }
  throw new Error('sing-box did not open the routing listeners');
}

async function writeRecord(name: string, value: unknown) {
  const temporary = inbox + '/.record-' + randomUUID();
  try {
    await writeFile(temporary, JSON.stringify(value), {
      mode: 0o600,
      flag: 'wx',
    });
    await rename(temporary, inbox + '/' + name);
  } finally {
    await rm(temporary, { force: true });
  }
}

let pendingStatus:
  | { revision: string; state: 'applied' | 'error'; message?: string }
  | undefined;

async function flushStatus() {
  if (!pendingStatus) return;
  try {
    await writeRecord('status.json', pendingStatus);
    pendingStatus = undefined;
  } catch (error) {
    console.error('Could not write routing status:', errorMessage(error));
  }
}

function errorMessage(error: unknown) {
  return error instanceof Error
    ? error.message.slice(0, 1200)
    : 'Routing operation failed';
}

async function readRequest(name: string) {
  const file = await open(
    inbox + '/' + name,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK
  );
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size > routingRequestMaxBytes) {
      throw new Error('Invalid routing request file');
    }
    const request = routingRequestSchema.parse(
      JSON.parse(await file.readFile('utf8'))
    );
    const hash = routingRevision(
      request.groups,
      request.sourcePeers,
      request.access
    );
    if (hash !== request.revision) {
      throw new Error('Routing revision does not match the policy');
    }
    return request;
  } finally {
    await file.close();
  }
}

async function apply(request: RoutingRequest) {
  const networks = addresses(inbound);
  verifySources(request, networks);
  const previous = applied;
  const nextNft = renderNft(request, inbound, networks);
  const transitionNft = previous
    ? renderNft(request, inbound, networks, previous)
    : nextNft;
  const file = runtimePath(request);
  let switched = false;
  try {
    await writeFile(file, JSON.stringify(renderSingBox(request, dns, by)), {
      mode: 0o600,
    });
    command('sing-box', ['check', '-c', file]);
    command('nft', ['--check', '-f', '-'], transitionNft);
    ensureRouting(request);

    // Stop the previous policy before its listeners can receive newly marked
    // sources. The independent ingress guard protects the transition.
    switched = true;
    await stopBox();
    command('nft', ['-f', '-'], transitionNft);
    if (proxySources(request).length) await startBox(request);
    await writeRecord('applied.json', request);
    applied = request;
    appliedNft = transitionNft;
    appliedNetworks = undefined;
    try {
      refreshCapture(request);
    } catch (error) {
      console.error('Could not release transition protection', error);
    }
  } catch (error) {
    if (switched) {
      await stopBox();
      if (previous && appliedNft) {
        command('nft', ['-f', '-'], appliedNft);
        if (proxySources(previous).length) await startBox(previous);
      }
    }
    throw error;
  } finally {
    if (file !== (applied && runtimePath(applied))) {
      await rm(file, { force: true });
    } else if (previous && previous.revision !== request.revision) {
      await rm(runtimePath(previous), { force: true });
    }
  }
}

function refreshCapture(request: RoutingRequest) {
  const networks = addresses(inbound);
  const signature = JSON.stringify(networks);
  if (signature === appliedNetworks) return;
  verifySources(request, networks);
  const rules = renderNft(request, inbound, networks);
  command('nft', ['-f', '-'], rules);
  appliedNft = rules;
  appliedNetworks = signature;
}

await mkdir(runtime, { recursive: true, mode: 0o700 });
await mkdir('/var/lib/wg-routing', { recursive: true, mode: 0o700 });
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    closing = true;
  });
}

let lastApplied: RoutingRequest | undefined;
try {
  lastApplied = await readRequest('applied.json');
} catch (error) {
  if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
    console.error('Could not read last applied routing policy', error);
  }
}

let restoreAt = 0;
let networkCheckAt = 0;
let routeError = false;
let hadRequest = false;
while (!closing) {
  let restoreError: string | undefined;
  if (!applied && lastApplied && Date.now() >= restoreAt) {
    try {
      await apply(lastApplied);
      processed = lastApplied.revision;
      retryAt = 0;
      pendingStatus = { revision: lastApplied.revision, state: 'applied' };
    } catch (error) {
      console.error('Could not restore last applied routing policy', error);
      restoreError = errorMessage(error);
      restoreAt = Date.now() + 5000;
    }
  }

  let request: RoutingRequest | undefined;
  try {
    request = await readRequest('request.json');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      console.error('Could not read routing request:', errorMessage(error));
    }
  }
  const returningToApplied = hadRequest && !request && applied !== undefined;
  hadRequest = Boolean(request);
  if (returningToApplied) {
    processed = applied?.revision;
    retryAt = 0;
    networkCheckAt = 0;
  }
  if (!request && lastApplied && restoreError) {
    pendingStatus = {
      revision: lastApplied.revision,
      state: 'error',
      message: restoreError,
    };
  }

  try {
    if (
      request &&
      (processed !== request.revision || (retryAt > 0 && Date.now() >= retryAt))
    ) {
      // Validate each published revision even when a previous one was rejected.
      processed = request.revision;
      await apply(request);
      retryAt = 0;
      pendingStatus = { revision: request.revision, state: 'applied' };
    } else if (applied && proxySources(applied).length && !boxRunning()) {
      await stopBox();
      try {
        await startBox(applied);
      } catch (error) {
        await stopBox();
        throw error;
      }
      if (!routeError && (!request || request.revision === applied.revision)) {
        pendingStatus = { revision: applied.revision, state: 'applied' };
      }
    }
  } catch (error) {
    const message = errorMessage(error);
    console.error(message);
    if (request && processed === request.revision) retryAt = Date.now() + 10000;
    const failed = request ?? applied;
    if (failed) {
      pendingStatus = { revision: failed.revision, state: 'error', message };
    }
  }
  // Persist document-only edits without restarting listeners or reapplying rules.
  const snapshot = pendingPolicySnapshot(request, applied);
  if (snapshot && !retryAt) {
    try {
      await writeRecord('applied.json', snapshot);
      applied = snapshot;
      if (!routeError) {
        pendingStatus = { revision: snapshot.revision, state: 'applied' };
      }
    } catch (error) {
      // Keep the old snapshot and retry the write on the next iteration.
      const message = errorMessage(error);
      console.error('Could not update the routing snapshot', message);
      pendingStatus = { revision: snapshot.revision, state: 'error', message };
    }
  }
  if (applied && Date.now() >= networkCheckAt) {
    networkCheckAt = Date.now() + 2000;
    const reportHealth =
      !request || (request.revision === applied.revision && !retryAt);
    try {
      refreshCapture(applied);
      if (usesByExit(applied)) ensureRouting(applied);
      if (
        (routeError || returningToApplied) &&
        reportHealth &&
        (boxRunning() || !proxySources(applied).length)
      ) {
        pendingStatus = { revision: applied.revision, state: 'applied' };
      }
      routeError = false;
    } catch (error) {
      routeError = true;
      const message = errorMessage(error);
      console.error('Could not reconcile routing interfaces:', message);
      if (reportHealth) {
        pendingStatus = { revision: applied.revision, state: 'error', message };
      }
    }
  }
  let canReport = true;
  if (
    applied &&
    request?.revision === applied.revision &&
    appliedNetworks !== undefined
  ) {
    try {
      const release = [
        'destroy table inet ' + bootstrapTable,
        'add table inet ' + accessPendingTable,
        'destroy chain inet ' +
          accessPendingTable +
          ' ' +
          accessPendingChain(applied.revision),
      ];
      if (!pendingPolicySnapshot(request, applied)) {
        release.push(
          'destroy chain inet ' +
            accessPendingTable +
            ' ' +
            accessPendingChain(recoveryBarrierRevision(applied))
        );
      }
      command('nft', ['-f', '-'], release.join('\n') + '\n');
    } catch (error) {
      canReport = false;
      console.error('Could not release startup or access protection', error);
    }
  } else if (applied?.access?.length && appliedNetworks !== undefined) {
    // Release only the startup barrier backed by this restored ACL snapshot.
    // The pending guard for changed ACLs stays tied to the desired revision.
    try {
      command(
        'nft',
        ['-f', '-'],
        'add table inet ' +
          bootstrapTable +
          '\n' +
          'destroy chain inet ' +
          bootstrapTable +
          ' ' +
          bootstrapAccessChain(applied.revision) +
          '\n'
      );
    } catch (error) {
      console.error('Could not release restored access protection', error);
    }
  } else if (
    pendingStatus?.state === 'applied' &&
    appliedNetworks === undefined
  ) {
    canReport = false;
  }
  if (canReport) await flushStatus();
  await sleep(1000);
}
await stopBox();
