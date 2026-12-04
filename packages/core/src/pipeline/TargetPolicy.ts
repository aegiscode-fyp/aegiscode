import { isIP } from "node:net";

/**
 * Safety rule for dynamic scans: ZAP sends real attacks, so by default only apps on this
 * computer or on a private network may be scanned. A public target needs an explicit
 * allowRemoteTarget, and must be an app the user owns. Cloud metadata and link-local
 * addresses (169.254.0.0/16, fe80::/10) are never treated as local.
 */
export class TargetPolicy {
  /** True for localhost, *.localhost, host.docker.internal, loopback and private IP ranges. */
  static isLocalOrPrivate(hostname: string): boolean {
    const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (host === "localhost" || host.endsWith(".localhost") || host === "host.docker.internal") return true;
    const version = isIP(host);
    if (version === 4) return TargetPolicy.isPrivateIPv4(host);
    if (version === 6) return host === "::1" || /^f[cd][0-9a-f]{2}:/.test(host);
    return false;
  }

  private static isPrivateIPv4(ip: string): boolean {
    const [a = 0, b = 0] = ip.split(".").map(Number);
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
}
