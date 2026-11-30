// Whether a client address is covered by an allow-list: exact addresses, or IPv4 CIDR blocks.
// An IPv6 entry is compared exactly: a partial match there is a mistake that silently widens the list.

function ipv4ToInt(address: string) {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = value * 256 + octet;
  }
  return value;
}

// Docker hands an IPv4 address over as ::ffff:a.b.c.d, which must compare equal to the plain form.
function normalise(address: string) {
  const trimmed = address.trim().toLowerCase();
  return trimmed.startsWith("::ffff:") ? trimmed.slice(7) : trimmed;
}

function matchesEntry(clientIp: string, entry: string) {
  const slash = entry.indexOf("/");
  if (slash === -1) return clientIp === normalise(entry);

  // Digits only: an empty or malformed size would otherwise read as 0, and a /0 lets every address in.
  const size = entry.slice(slash + 1);
  if (!/^\d{1,2}$/.test(size)) return false;

  const network = ipv4ToInt(normalise(entry.slice(0, slash)));
  const bits = Number(size);
  const client = ipv4ToInt(clientIp);
  if (network === null || client === null || bits > 32) return false;
  if (bits === 0) return true;

  // Shifting gives a signed 32-bit value: both sides are compared unsigned.
  const mask = (-1 << (32 - bits)) >>> 0;
  return ((client >>> 0) & mask) === ((network >>> 0) & mask);
}

/** Whether `clientIp` may use a key restricted to `allowList`. An empty list: anywhere. */
export function ipAllowed(clientIp: string, allowList: readonly string[]) {
  if (allowList.length === 0) return true;
  const client = normalise(clientIp);
  return allowList.some((entry) => matchesEntry(client, entry));
}
