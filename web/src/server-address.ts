// The address of a partner's server is "host:port": an IP address in its
// shortest form or a DNS name in lower case with at least two labels, and a
// port from 1 to 65535. This is the one form that freightctl stores
// (internal/egress ValidAddress). The console refuses any other, so that a
// person approves what the server would really use.

import { ApiError } from "./types";

/** The longest DNS name, a colon and the longest port. */
export const maxServerAddress = 253 + 1 + 5;

const label = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export function validServerAddress(address: string): boolean {
  const parts = /^(\[[0-9a-f:]+\]|[0-9a-z.-]+):([1-9][0-9]{0,4})$/.exec(address);
  const host = parts?.[1];
  if (!host || Number(parts[2]) > 65535) return false;
  if (host.startsWith("[")) {
    try {
      if (new URL(`https://${host}`).hostname !== host) return false;
    } catch {
      return false;
    }
    // No group of machines and no IPv4 address in IPv6 clothes, which
    // "any address" ([::]) also is. Of those, only this machine is real.
    return host === "[::1]" || !/^\[(ff[0-9a-f]{2}:|::((ffff:)?[0-9a-f]{1,4}:)?[0-9a-f]{0,4}\]$)/.test(host);
  }
  const labels = host.split(".");
  if (labels.length === 4 && labels.every((l) => /^(0|[1-9][0-9]{0,2})$/.test(l) && Number(l) < 256))
    return host !== "0.0.0.0" && !(Number(labels[0]) >= 224 && Number(labels[0]) <= 239);
  // The last label of a name starts with a letter, because programs read
  // "10.1" and "0x7f.1" as addresses.
  return host.length <= 253 && labels.length > 1 && labels.every((l) => label.test(l)) && /\.[a-z][^.]*$/.test(host);
}

/** Reads an address in a server's answer. */
export function asServerAddress(value: unknown): string {
  if (typeof value !== "string" || !validServerAddress(value)) throw new ApiError("invalid_server_response", 502);
  return value;
}
