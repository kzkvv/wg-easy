import { domainToASCII } from 'node:url';
import {
  asCidr,
  routingPeerMark,
  sourceFamily,
  type RoutingRequest,
  type RoutingRule,
} from './policy.ts';

export const mark = '0x776700';
export const byMark = 0x776701;
export const redirectTable = '1872';
export const byTable = '1873';
export const nftTable = 'wg_easy_routing';
export const proxyPorts = { 4: 17890, 6: 17891 };

function domainValue(value: string) {
  return domainToASCII(
    value.replace(/^\./, '').replace(/\.$/, '')
  ).toLowerCase();
}

function match(rule: RoutingRule) {
  const value = rule.value;
  switch (rule.kind) {
    case 'domain':
      return { domain: domainValue(value) };
    case 'suffix':
      return { domain_suffix: domainValue(value) };
    case 'mask': {
      const regex = [...value.toLowerCase()]
        .map((char) => {
          if (char === '*') return '.*';
          if (char === '?') return '.';
          if (char === '.') return '\\.';
          return char;
        })
        .join('');
      return { domain_regex: '^' + regex + '$' };
    }
    case 'regex':
      return { domain_regex: value };
    case 'ip':
      return { ip_cidr: asCidr(value)! };
    case 'any':
      return {};
  }
}

export function renderSingBox(
  request: RoutingRequest,
  dns: string,
  by: string
) {
  const clients = request.groups.flatMap((group) => group.sources);
  const usesBy = request.groups.some(
    (group) =>
      group.defaultExit === 'BY' ||
      group.rules.some((rule) => rule.exit === 'BY')
  );
  const inbounds = [4, 6].flatMap((family) => {
    if (!clients.some((address) => sourceFamily(address) === family)) return [];
    return [
      {
        type: 'tproxy',
        tag: 'vpn' + family,
        listen: family === 4 ? '0.0.0.0' : '::',
        listen_port: proxyPorts[family as 4 | 6],
      },
    ];
  });
  const rules = request.groups.flatMap((group) => {
    const source_ip_cidr = group.sources.map((address) => asCidr(address)!);
    return [
      ...group.rules.map((rule) => ({
        ...match(rule),
        source_ip_cidr,
        ...(rule.network === 'any' ? {} : { network: rule.network }),
        ...(rule.port === null ? {} : { port: rule.port }),
        action: 'route',
        outbound: rule.exit,
      })),
      { source_ip_cidr, action: 'route', outbound: group.defaultExit },
    ];
  });
  return {
    log: { level: 'warn' },
    dns: {
      servers: [
        { type: 'udp', tag: 'upstream', server: dns },
        {
          type: 'fakeip',
          tag: 'fake',
          inet4_range: '198.18.0.0/15',
          inet6_range: 'fc00::/18',
        },
      ],
      rules: [
        {
          query_type: ['A', 'AAAA'],
          action: 'route',
          server: 'fake',
          rewrite_ttl: 5,
        },
      ],
      final: 'upstream',
    },
    experimental: {
      cache_file: {
        enabled: true,
        path: '/var/lib/wg-routing/fakeip.db',
        store_fakeip: true,
      },
    },
    inbounds,
    outbounds: [
      { type: 'direct', tag: 'NL' },
      ...(usesBy
        ? [
            {
              type: 'direct',
              tag: 'BY',
              bind_interface: by,
              routing_mark: byMark,
            },
          ]
        : []),
    ],
    route: {
      default_domain_resolver: 'upstream',
      rules: [
        { port: 53, action: 'hijack-dns' },
        { action: 'sniff', sniffer: ['http', 'tls', 'quic'], timeout: '250ms' },
        { action: 'resolve', server: 'upstream' },
        ...rules,
        { action: 'reject' },
      ],
    },
  };
}

export type InterfaceAddress = {
  family: 'inet' | 'inet6';
  local: string;
  prefixlen: number;
};

export function renderNft(
  request: RoutingRequest,
  inbound: string,
  networks: InterfaceAddress[],
  previous?: RoutingRequest
) {
  const clients = request.groups.flatMap((group) => group.sources);
  const previousSources =
    previous?.groups.flatMap((group) => group.sources) ?? [];
  const active = ([4, 6] as const).filter((family) =>
    clients.some((address) => sourceFamily(address) === family)
  );
  const sets: string[] = [];
  const redirect: string[] = [];
  const guard: string[] = [];
  for (const family of active) {
    const ip = family === 4 ? 'ip' : 'ip6';
    const addressType = family === 4 ? 'ipv4_addr' : 'ipv6_addr';
    const sources = clients.filter(
      (address) => sourceFamily(address) === family
    );
    const match =
      'iifname "' + inbound + '" ' + ip + ' saddr . meta mark @peers' + family;
    const peers = sources.map(
      (address) =>
        address + ' . ' + routingPeerMark(request.sourcePeers?.[address])
    );
    const redirectTo = family === 4 ? 'ip to 127.0.0.1:' : 'ip6 to [::1]:';
    const reroute =
      ' tproxy ' +
      redirectTo +
      proxyPorts[family] +
      ' meta mark set ' +
      mark +
      ' counter accept';
    sets.push(
      'set peers' +
        family +
        ' { type ' +
        addressType +
        ' . mark; flags interval; elements = { ' +
        peers.join(', ') +
        ' }; }'
    );
    redirect.push(
      match + ' meta l4proto { tcp, udp } th dport 53' + reroute,
      match + ' fib daddr type { local, multicast, broadcast } return'
    );
    for (const subnet of networks.filter(
      (entry) => entry.family === (family === 4 ? 'inet' : 'inet6')
    )) {
      const excluded =
        match +
        ' ' +
        ip +
        ' daddr ' +
        subnet.local +
        '/' +
        subnet.prefixlen +
        ' return';
      redirect.push(excluded);
      guard.push(excluded);
    }
    redirect.push(match + ' meta l4proto { tcp, udp }' + reroute);
    guard.push(match + ' drop');
  }
  for (const source of previousSources) {
    const family = sourceFamily(source);
    const protocol = family === 4 ? 'ip' : 'ip6';
    const match =
      'iifname "' +
      inbound +
      '" ' +
      protocol +
      ' saddr ' +
      source +
      ' meta mark ' +
      routingPeerMark(previous?.sourcePeers?.[source]);
    // The old sources may stop being captured while the new proxy starts.
    // Keep them blocked until the new snapshot has been committed.
    for (const subnet of networks.filter(
      (entry) => entry.family === (family === 4 ? 'inet' : 'inet6')
    )) {
      guard.push(
        match +
          ' ' +
          protocol +
          ' daddr ' +
          subnet.local +
          '/' +
          subnet.prefixlen +
          ' return'
      );
    }
    guard.push(match + ' drop');
  }
  return [
    'destroy table inet ' + nftTable,
    'table inet ' + nftTable + ' {',
    ...sets,
    'chain capture { type filter hook prerouting priority mangle; policy accept;',
    ...redirect,
    '}',
    'chain protect { type filter hook input priority -1; policy accept;',
    ...active.map(
      (family) =>
        'meta mark != ' +
        mark +
        ' meta l4proto { tcp, udp } th dport ' +
        proxyPorts[family] +
        ' drop'
    ),
    '}',
    'chain forward_guard { type filter hook forward priority -1; policy accept;',
    ...guard,
    '}',
    '}',
    '',
  ].join('\n');
}
