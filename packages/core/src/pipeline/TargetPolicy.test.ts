import { describe, expect, it } from "vitest";
import { TargetPolicy } from "./TargetPolicy.js";

describe("TargetPolicy", () => {
  it.each(["localhost", "app.localhost", "127.0.0.1", "127.8.9.1", "10.0.0.5", "172.16.0.1", "172.31.255.255",
    "192.168.1.20", "[::1]", "[fd12:3456::1]", "host.docker.internal", "LOCALHOST"])("treats %s as local", (host) => {
    expect(TargetPolicy.isLocalOrPrivate(host)).toBe(true);
  });

  it.each(["example.com", "8.8.8.8", "172.32.0.1", "169.254.169.254", "[fe80::1]", "[2001:db8::1]",
    "localhost.example.com", "192.169.0.1"])("treats %s as remote", (host) => {
    expect(TargetPolicy.isLocalOrPrivate(host)).toBe(false);
  });
});
