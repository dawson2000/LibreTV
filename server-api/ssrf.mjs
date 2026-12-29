// 零依赖跨运行时 SSRF 校验模块：不使用 node:* 内置模块，兼容 Node 20+ 与 Cloudflare Workers。

function parseIPv4Octets(text) {
  const match = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(text);
  if (!match) return null;
  const a = Number(match[1]);
  const b = Number(match[2]);
  const c = Number(match[3]);
  const d = Number(match[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) return null;
  return [a, b, c, d];
}

function isPrivateIPv4Octets(a, b, c, _d, allowProxychainsDns = false) {
  // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
  if (a === 0 || a === 10 || a === 127) return true;
  // 100.64.0.0/10 (CGNAT / Shared Address Space)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 169.254.0.0/16 (Link-Local / Cloud Metadata)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (Private; does NOT block Cloudflare 172.64-71.*)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.0.0.0/24 (IETF Protocol Assignments) & 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  // 192.88.99.0/24 (6to4 Relay Anycast, deprecated)
  if (a === 192 && b === 88 && c === 99) return true;
  // 192.168.0.0/16 (Private)
  if (a === 192 && b === 168) return true;
  // 198.18.0.0/15 (Benchmarking)
  if (a === 198 && (b === 18 || b === 19)) return true;
  // 198.51.100.0/24 (TEST-NET-2)
  if (a === 198 && b === 51 && c === 100) return true;
  // 203.0.113.0/24 (TEST-NET-3)
  if (a === 203 && b === 0 && c === 113) return true;
  // 224.0.0.0/4 (Multicast): 仅在 allowProxychainsDns === true 时豁免 224.0.0.0/8（proxychains remote_dns_subnet 224），225..239 始终拒绝
  if (a === 224) return !allowProxychainsDns;
  if (a >= 225 && a <= 239) return true;
  // 240.0.0.0/4 (Reserved / Broadcast 255.255.255.255)
  if (a >= 240) return true;
  return false;
}

function parseIPv6Groups(address) {
  let ip = address;
  if (!ip.includes(':')) return null;

  if (ip.includes('.')) {
    const lastColon = ip.lastIndexOf(':');
    if (lastColon === -1) return null;
    const octets = parseIPv4Octets(ip.slice(lastColon + 1));
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  let parts;
  if (ip.includes('::')) {
    const halves = ip.split('::');
    if (halves.length !== 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    parts = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    parts = ip.split(':');
    if (parts.length !== 8) return null;
  }

  const groups = parts.map(part => (/^[0-9a-f]{1,4}$/.test(part) ? parseInt(part, 16) : -1));
  return groups.every(n => n >= 0 && n <= 0xffff) ? groups : null;
}

// 内网与保留地址校验：阻止代理访问服务器所在内网、云元数据接口或特殊保留地址段。
export function isPrivateAddress(address, { allowProxychainsDns = false } = {}) {
  let ip = String(address || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIndex = ip.indexOf('%');
  if (zoneIndex !== -1) ip = ip.slice(0, zoneIndex);
  ip = ip.replace(/\.+$/, '');
  if (!ip) return false;

  const ipv4 = parseIPv4Octets(ip);
  if (ipv4) {
    return isPrivateIPv4Octets(ipv4[0], ipv4[1], ipv4[2], ipv4[3], Boolean(allowProxychainsDns));
  }

  if (ip.includes(':')) {
    const groups = parseIPv6Groups(ip);
    // 含冒号却无法按 IPv6 解析的地址按 fail-closed 拒绝
    if (!groups) return true;
    const [g0, g1, g2, g3, g4, g5] = groups;

    // ::/96（含 ::、::1 及已弃用的 IPv4-compatible 地址）
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true;
    // ::ffff:0:0/96（所有 IPv4-mapped IPv6，含十六进制压缩形式如 ::ffff:7f00:1）
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return true;
    // ::ffff:0:0:0/96（SIIT IPv4-translated）
    if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true;
    // 64:ff9b::/96 与 64:ff9b:1::/48（NAT64）
    if (g0 === 0x0064 && g1 === 0xff9b && ((g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) || g2 === 0x0001)) return true;
    // 100::/64（Discard-Only）
    if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
    // 2001:0000::/32（Teredo tunneling）
    if (g0 === 0x2001 && g1 === 0x0000) return true;
    // 2001:db8::/32（Documentation）
    if (g0 === 0x2001 && g1 === 0x0db8) return true;
    // 2002::/16（6to4 内嵌私有/保留 IPv4，始终不豁免 224/8）
    if (g0 === 0x2002 && isPrivateIPv4Octets(g1 >> 8, g1 & 0xff, g2 >> 8, g2 & 0xff, false)) return true;
    // fc00::/7（ULA）、fe80::/10（Link-Local）、fec0::/10（Site-Local）、ff00::/8（Multicast）
    if (
      (g0 & 0xfe00) === 0xfc00 ||
      (g0 & 0xffc0) === 0xfe80 ||
      (g0 & 0xffc0) === 0xfec0 ||
      (g0 & 0xff00) === 0xff00
    ) {
      return true;
    }
    return false;
  }

  return false;
}

export function matchesBlockedIpPrefix(address, blockedIpPrefixes = []) {
  if (!Array.isArray(blockedIpPrefixes) || blockedIpPrefixes.length === 0) {
    return false;
  }
  let ip = String(address || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIndex = ip.indexOf('%');
  if (zoneIndex !== -1) ip = ip.slice(0, zoneIndex);
  ip = ip.replace(/\.+$/, '');
  if (!ip) return false;

  for (const rawPrefix of blockedIpPrefixes) {
    const prefix = String(rawPrefix || '').trim().toLowerCase();
    if (prefix && ip.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

export function stripUrlCredentialsAndHash(urlInput) {
  const parsed = urlInput instanceof URL ? new URL(urlInput.href) : new URL(String(urlInput));
  parsed.username = '';
  parsed.password = '';
  parsed.hash = '';
  return parsed;
}

export function isValidPublicUrl(
  urlString,
  { blockedHosts = [], blockedIpPrefixes = [] } = {}
) {
  if (typeof urlString !== 'string' && !(urlString instanceof URL)) {
    return false;
  }

  let parsed;
  try {
    parsed = urlString instanceof URL ? urlString : new URL(urlString);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }

  let hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIndex = hostname.indexOf('%');
  if (zoneIndex !== -1) hostname = hostname.slice(0, zoneIndex);
  hostname = hostname.replace(/\.+$/, '');
  if (!hostname) {
    return false;
  }

  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    return false;
  }

  if (Array.isArray(blockedHosts) && blockedHosts.length > 0) {
    for (const rawEntry of blockedHosts) {
      const normalized = String(rawEntry || '')
        .trim()
        .toLowerCase()
        .replace(/^\[|\]$/g, '')
        .replace(/\.+$/, '');
      if (normalized && hostname === normalized) {
        return false;
      }
    }
  }

  if (matchesBlockedIpPrefix(hostname, blockedIpPrefixes)) {
    return false;
  }

  // URL 字面量（含 IP 字面量）严禁豁免 224.0.0.0/4 组播地址；allowProxychainsDns 仅限 DNS 解析阶段使用
  if (isPrivateAddress(hostname)) {
    return false;
  }

  return true;
}
