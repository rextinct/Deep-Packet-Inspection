/**
 * Per-Stream Encryption Detection (RevTab.pdf Section V.2.d)
 *
 * Identifies encrypted traffic from:
 *  - Well-known encrypted ports (443 HTTPS, 22 SSH, 993 IMAPS, 995 POP3S, 465 SMTPS, 8443)
 *  - TLS record / handshake headers (0x16 0x03 0x00..0x04)
 *  - SSH banners ("SSH-2.0-", "SSH-1.")
 *  - Plaintext stream upgrades to TLS (FTP "AUTH TLS", SMTP/IMAP "STARTTLS")
 *
 * Encrypted payloads are routed around the plaintext DFA, logged as uninspected, and forwarded.
 */

const ENCRYPTED_PORTS = new Map([
  [443, "HTTPS"],
  [8443, "HTTPS"],
  [22, "SSH"],
  [993, "IMAPS"],
  [995, "POP3S"],
  [465, "SMTPS"],
  [990, "FTPS"],
]);

/**
 * Check if ports alone indicate a well-known encrypted service.
 */
export function detectEncryptedPort(srcPort, dstPort) {
  if (ENCRYPTED_PORTS.has(dstPort)) return ENCRYPTED_PORTS.get(dstPort);
  if (ENCRYPTED_PORTS.has(srcPort)) return ENCRYPTED_PORTS.get(srcPort);
  return null;
}

/**
 * Inspect reassembled stream bytes for TLS record headers, SSH banners, or STARTTLS / AUTH TLS upgrades.
 * Returns { encrypted: boolean, l7: string | null, reason: string | null }.
 */
export function checkStreamEncryption(payload, srcPort, dstPort, alreadyUpgraded = false) {
  if (alreadyUpgraded) {
    return { encrypted: true, l7: "TLS", reason: "Upgraded to TLS" };
  }

  const portLabel = detectEncryptedPort(srcPort, dstPort);
  if (portLabel) {
    return { encrypted: true, l7: portLabel, reason: `Well-known encrypted port (${portLabel})` };
  }

  if (!payload || payload.length < 3) {
    return { encrypted: false, l7: null, reason: null };
  }

  // TLS record header: ContentType 0x16 (Handshake) or 0x17 (AppData), LegacyVersion 0x03 0x00..0x04
  if (
    (payload[0] === 0x16 || payload[0] === 0x17) &&
    payload[1] === 0x03 &&
    payload[2] >= 0x00 &&
    payload[2] <= 0x04
  ) {
    return { encrypted: true, l7: "TLS", reason: "TLS record/handshake header detected" };
  }

  // SSH banner: "SSH-1." or "SSH-2."
  if (
    payload.length >= 6 &&
    payload[0] === 0x53 &&
    payload[1] === 0x53 &&
    payload[2] === 0x48 &&
    payload[3] === 0x2d &&
    (payload[4] === 0x31 || payload[4] === 0x32) &&
    payload[5] === 0x2e
  ) {
    return { encrypted: true, l7: "SSH", reason: "SSH protocol banner detected" };
  }

  // Check plaintext TLS upgrade commands (FTP AUTH TLS, STARTTLS)
  if (payload.length >= 8) {
    const headStr = new TextDecoder("latin1")
      .decode(payload.subarray(0, Math.min(payload.length, 64)))
      .toUpperCase();
    if (headStr.includes("AUTH TLS") || headStr.includes("STARTTLS")) {
      return {
        encrypted: true,
        l7: "TLS-Upgrade",
        reason: "Plaintext stream upgraded to TLS (AUTH TLS / STARTTLS)",
      };
    }
  }

  return { encrypted: false, l7: null, reason: null };
}

/**
 * Infer L7 protocol label for plaintext traffic.
 */
export function classifyPlaintextL7(proto, srcPort, dstPort, payload) {
  if (proto === "UDP") {
    if (srcPort === 53 || dstPort === 53) return "DNS";
    return "UDP-Raw";
  }
  if (srcPort === 80 || dstPort === 80 || srcPort === 8080 || dstPort === 8080 || dstPort === 8000) {
    return "HTTP";
  }
  if (srcPort === 21 || dstPort === 21) return "FTP";
  if (srcPort === 23 || dstPort === 23) return "Telnet";
  if (srcPort === 53 || dstPort === 53) return "DNS";

  // Fallback payload sniffing for HTTP on non-standard ports
  if (payload && payload.length >= 4) {
    const prefix = String.fromCharCode(payload[0], payload[1], payload[2], payload[3]);
    if (
      prefix === "GET " ||
      prefix === "POST" ||
      prefix === "PUT " ||
      prefix === "HEAD" ||
      prefix === "HTTP"
    ) {
      return "HTTP";
    }
  }
  return "TCP-Raw";
}
