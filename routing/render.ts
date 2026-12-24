import { domainToASCII } from 'node:url';
import {
  asCidr,
  fakeIpv4,
  fakeIpv6,
  hasDomainAccess,
  proxySources,
  usesByExit,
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
  const clients = proxySources(request);
  const usesBy = usesByExit(request);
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
  const access = request.access ?? [];
  const restricted = access.flatMap(({ sources }) =>
    sources.map((source) => asCidr(source)!)
  );
  const dnsRules = access.flatMap(({ sources, deny, allow }) => {
    const source_ip_cidr = sources.map((source) => asCidr(source)!);
    return [
      ...(deny.domains.length
        ? [
            {
              source_ip_cidr,
              domain: deny.domains,
              action: 'reject',
              no_drop: true,
            },
          ]
        : []),
      // When IP allowances exist, defer the answer's IP check to connection time.
      ...(allow.domains.length && !allow.ips.length
        ? [
            {
              type: 'logical',
              mode: 'and',
              rules: [
                { source_ip_cidr },
                { domain: allow.domains, invert: true },
              ],
              action: 'reject',
              no_drop: true,
            },
          ]
        : []),
    ];
  });
  const accessRules = access.flatMap(
    ({ sources, deny, allow, outsideAllowedIps }) => {
      const source = {
        source_ip_cidr: sources.map((address) => asCidr(address)!),
      };
      const rejected = [
        ...(deny.ips.length
          ? [{ ...source, ip_cidr: deny.ips, action: 'reject', no_drop: true }]
          : []),
      ];
      const checks: Array<Record<string, unknown>> = [...rejected];
      if (deny.domains.length) {
        checks.push({
          ...source,
          domain: deny.domains,
          action: 'reject',
          no_drop: true,
        });
      }
      const allowed = {
        ...(allow.ips.length ? { ip_cidr: allow.ips } : {}),
        ...(allow.domains.length ? { domain: allow.domains } : {}),
      };
      if (Object.keys(allowed).length) {
        checks.push({
          type: 'logical',
          mode: 'and',
          rules: [source, { ...allowed, invert: true }],
          action: 'reject',
          no_drop: true,
        });
      }
      if (outsideAllowedIps.length) {
        checks.push({
          type: 'logical',
          mode: 'and',
          rules: [
            source,
            { ip_cidr: outsideAllowedIps },
            ...(allow.domains.length
              ? [{ domain: allow.domains, invert: true }]
              : []),
          ],
          action: 'reject',
          no_drop: true,
        });
      }
      return checks;
    }
  );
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
          inet4_range: fakeIpv4,
          inet6_range: fakeIpv6,
        },
      ],
      rules: [
        ...dnsRules,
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
        // Check the managed FakeIP hostname and the exact candidates that will
        // be dialed before sniffing can supply an untrusted hostname.
        ...(restricted.length
          ? [
              {
                source_ip_cidr: restricted,
                action: 'resolve',
                server: 'upstream',
              },
              {
                type: 'logical',
                mode: 'and',
                rules: [
                  { source_ip_cidr: restricted },
                  { ip_cidr: ['0.0.0.0/0', '::/0'], invert: true },
                ],
                action: 'reject',
                no_drop: true,
              },
            ]
          : []),
        ...accessRules,
        { action: 'sniff', sniffer: ['http', 'tls', 'quic'], timeout: '250ms' },
        {
          ...(restricted.length
            ? { source_ip_cidr: restricted, invert: true }
            : {}),
          action: 'resolve',
          server: 'upstream',
        },
        ...rules,
        ...(restricted.length
          ? [{ source_ip_cidr: restricted, action: 'route', outbound: 'NL' }]
          : []),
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

function renderDestinationAccess(
  request: RoutingRequest,
  inbound: string,
  previous?: RoutingRequest
) {
  const rules: string[] = [];
  const capture: string[] = [];
  const late: string[] = [];
  const routed = new Set(request.groups.flatMap(({ sources }) => sources));
  const policies = [
    ...(request.access ?? []).map((rule) => ({ rule, active: true })),
    ...(previous?.access ?? []).map((rule) => ({ rule, active: false })),
  ];

  for (const { rule, active } of policies) {
    for (const family of [4, 6] as const) {
      const protocol = family === 4 ? 'ip' : 'ip6';
      const sources = rule.sources.filter(
        (source) => sourceFamily(source) === family
      );
      if (!sources.length) continue;
      const match =
        'iifname "' + inbound + '" meta mark ' + routingPeerMark(rule.peerId);
      const dns = ' meta l4proto { tcp, udp } th dport 53';
      const fake =
        ' meta l4proto { tcp, udp } ' +
        protocol +
        ' daddr ' +
        (family === 4 ? fakeIpv4 : fakeIpv6);
      const denied = rule.deny.ips.filter((ip) => sourceFamily(ip) === family);
      const allowed = rule.allow.ips.filter(
        (ip) => sourceFamily(ip) === family
      );
      const proxy =
        hasDomainAccess(rule) || sources.some((source) => routed.has(source));
      const target = family === 4 ? 'ip to 127.0.0.1:' : 'ip6 to [::1]:';
      const tproxy =
        ' tproxy ' +
        target +
        proxyPorts[family] +
        ' meta mark set ' +
        mark +
        ' counter accept';
      for (const source of sources) {
        const peer = match + ' ' + protocol + ' saddr ' + source;
        if (denied.length) {
          const blocked =
            ' ' + protocol + ' daddr { ' + denied.join(', ') + ' }';
          if (proxy) {
            // The proxy checks all resolved addresses. Only managed TCP/UDP
            // aliases may pass the early check; uncaptured packets still drop.
            const fakeRange = family === 4 ? fakeIpv4 : fakeIpv6;
            rules.push(
              peer +
                ' meta l4proto { tcp, udp } ' +
                protocol +
                ' daddr != ' +
                fakeRange +
                blocked +
                ' drop',
              peer + ' meta l4proto != { tcp, udp }' + blocked + ' drop'
            );
          } else {
            rules.push(peer + blocked + ' drop');
          }
          late.push(peer + blocked + ' drop');
        }
        if (rule.allow.ips.length || rule.allow.domains.length) {
          const drop =
            peer +
            (allowed.length
              ? ' ' + protocol + ' daddr != { ' + allowed.join(', ') + ' }'
              : '') +
            ' drop';
          // A separate chain per policy would require jumps for every peer.
          // Inline the exemptions without a terminal return so both the old
          // and new policies can still be checked in a transition batch.
          const exempt = proxy ? ' th dport != 53' : '';
          if (proxy) {
            const fakeRange = family === 4 ? fakeIpv4 : fakeIpv6;
            const outside = ' ' + protocol + ' daddr != ' + fakeRange;
            if (allowed.length) {
              // nft encodes each address predicate independently; intersect
              // both the FakeIP exclusion and the explicit IP allow set.
              rules.push(
                peer +
                  ' meta l4proto { tcp, udp }' +
                  exempt +
                  outside +
                  ' ' +
                  protocol +
                  ' daddr != { ' +
                  allowed.join(', ') +
                  ' } drop'
              );
            } else {
              rules.push(
                peer + ' meta l4proto { tcp, udp }' + exempt + outside + ' drop'
              );
            }
            rules.push(
              drop.replace(/ drop$/, ' meta l4proto != { tcp, udp } drop')
            );
          } else {
            rules.push(drop);
          }
          late.push(drop);
        }
        if (active && hasDomainAccess(rule)) {
          capture.push(
            peer + dns + tproxy,
            peer + dns + ' drop',
            peer + fake + tproxy,
            peer + fake + ' drop'
          );
        }
      }
    }
  }
  return { rules, capture, late };
}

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
  const destination = renderDestinationAccess(request, inbound, previous);
  const proxyFamilies = new Set(proxySources(request).map(sourceFamily));
  const sets: string[] = [];
  const redirect: string[] = [...destination.capture];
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
    'chain destination_access { type filter hook prerouting priority mangle - 1; policy accept;',
    ...destination.rules,
    '}',
    'chain capture { type filter hook prerouting priority mangle; policy accept;',
    ...redirect,
    '}',
    'chain translated_access { type filter hook prerouting priority dstnat + 5; policy accept;',
    ...destination.late,
    '}',
    'chain protect { type filter hook input priority -1; policy accept;',
    ...([...proxyFamilies] as (4 | 6)[]).map(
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
