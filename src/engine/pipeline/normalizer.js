/**
 * Streaming Per-Protocol Payload Normalizer (RevTab.pdf Section V.2.e)
 *
 * - HTTP: request line & headers (single-pass percent decoding, case folding, whitespace collapsing),
 *         query string & application/x-www-form-urlencoded bodies decode '+' as space;
 *         path portion leaves '+' unchanged.
 *         Tracks Content-Length for form bodies and falls back to raw on HTTP parser desync.
 * - FTP:  command text (case folding, whitespace collapsing).
 * - Telnet, DNS, and all other protocols: scanned raw so binary signatures are not corrupted.
 * - Carry-over state (pending percent escape like '%2' + '7', whitespace-collapse flag, HTTP region)
 *   persists across TCP segment boundaries in the flow entry!
 */

export function createNormalizerState(l7Protocol) {
  return {
    l7: l7Protocol,
    // HTTP regions: 'req_method' | 'req_path' | 'req_query' | 'req_ver' | 'headers' | 'body_form' | 'body_raw' | 'desync'
    httpRegion: l7Protocol === "HTTP" ? "req_method" : "raw",
    pendingPercent: "",       // "", "%", or "%H" carried across segment boundaries
    lastWasSpace: false,
    headerLineBuf: "",
    isFormBody: false,
    contentLengthRemaining: -1,
    crlfStage: 0,             // detects \r\n\r\n header-to-body boundary
    desynced: false,
  };
}

function isHexDigit(b) {
  return (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66);
}

function hexVal(b) {
  if (b >= 0x30 && b <= 0x39) return b - 0x30;
  if (b >= 0x41 && b <= 0x46) return b - 0x41 + 10;
  return b - 0x61 + 10;
}

function toLowerByte(b) {
  return b >= 0x41 && b <= 0x5a ? b + 32 : b;
}

function isHorizontalSpace(b) {
  return b === 0x20 || b === 0x09;
}

/**
 * Push a decoded byte with case folding and whitespace collapsing (applied AFTER percent decoding).
 */
function emitNormalizedByte(out, state, byteVal, collapseWhitespace = true) {
  const lowered = toLowerByte(byteVal);
  if (collapseWhitespace && isHorizontalSpace(lowered)) {
    if (!state.lastWasSpace) {
      out.push(0x20);
      state.lastWasSpace = true;
    }
    return;
  }
  state.lastWasSpace = false;
  out.push(lowered);
}

/**
 * Feed a chunk of reassembled stream bytes through the streaming normalizer.
 * Returns { bytes: Uint8Array, desyncedNow: boolean }.
 */
export function normalizeStreamChunk(state, chunk) {
  if (!chunk || chunk.length === 0) {
    return { bytes: new Uint8Array(0), desyncedNow: false };
  }

  // Telnet, DNS, and other raw protocols: never corrupt binary payloads
  if (state.l7 !== "HTTP" && state.l7 !== "FTP") {
    return { bytes: chunk, desyncedNow: false };
  }

  if (state.desynced) {
    return { bytes: chunk, desyncedNow: false };
  }

  // FTP: command text normalization (case folding + whitespace collapsing)
  if (state.l7 === "FTP") {
    const out = [];
    for (let i = 0; i < chunk.length; i++) {
      const b = chunk[i];
      if (b === 0x0d || b === 0x0a) {
        state.lastWasSpace = false;
        out.push(b);
      } else {
        emitNormalizedByte(out, state, b, true);
      }
    }
    return { bytes: new Uint8Array(out), desyncedNow: false };
  }

  // HTTP streaming normalization
  const out = [];
  let desyncedNow = false;

  const flushPendingRaw = () => {
    if (state.pendingPercent.length > 0) {
      for (let k = 0; k < state.pendingPercent.length; k++) {
        emitNormalizedByte(out, state, state.pendingPercent.charCodeAt(k), true);
      }
      state.pendingPercent = "";
    }
  };

  for (let i = 0; i < chunk.length; i++) {
    const b = chunk[i];

    // If we are inside a raw (non-form) HTTP body, scan bytes raw until Content-Length finishes
    if (state.httpRegion === "body_raw") {
      out.push(b);
      if (state.contentLengthRemaining > 0) {
        state.contentLengthRemaining--;
        if (state.contentLengthRemaining === 0) {
          // Reset for next pipelined/keep-alive HTTP request
          state.httpRegion = "req_method";
          state.isFormBody = false;
          state.contentLengthRemaining = -1;
          state.headerLineBuf = "";
          state.lastWasSpace = false;
        }
      }
      continue;
    }

    // Handle carry-over percent-escape (% or %H from previous byte/segment)
    if (state.pendingPercent.length === 1) {
      if (isHexDigit(b)) {
        state.pendingPercent += String.fromCharCode(b);
        continue;
      } else {
        flushPendingRaw();
        // fall through to process current byte b
      }
    } else if (state.pendingPercent.length === 2) {
      if (isHexDigit(b)) {
        const hi = hexVal(state.pendingPercent.charCodeAt(1));
        const lo = hexVal(b);
        const decoded = (hi << 4) | lo;
        state.pendingPercent = "";
        // Single-pass decoding: %2B -> literal '+' (0x2b), NOT converted to space!
        emitNormalizedByte(out, state, decoded, true);
        if (state.httpRegion === "body_form" && state.contentLengthRemaining > 0) {
          state.contentLengthRemaining = Math.max(0, state.contentLengthRemaining - 1);
          if (state.contentLengthRemaining === 0) {
            state.httpRegion = "req_method";
            state.isFormBody = false;
            state.contentLengthRemaining = -1;
          }
        }
        continue;
      } else {
        flushPendingRaw();
        // fall through to process current byte b
      }
    }

    // Track Content-Length countdown inside form body
    if (state.httpRegion === "body_form") {
      if (state.contentLengthRemaining > 0) {
        state.contentLengthRemaining--;
      }
      if (b === 0x25) {
        // '%'
        state.pendingPercent = "%";
        continue;
      }
      if (b === 0x2b) {
        // '+' in form body -> space (then collapsed)
        emitNormalizedByte(out, state, 0x20, true);
      } else {
        emitNormalizedByte(out, state, b, true);
      }
      if (state.contentLengthRemaining === 0) {
        state.httpRegion = "req_method";
        state.isFormBody = false;
        state.contentLengthRemaining = -1;
        state.headerLineBuf = "";
      }
      continue;
    }

    // Request line & Headers state transitions
    if (state.httpRegion === "req_method") {
      // Detect non-ASCII / binary desync at start of HTTP stream
      if (b < 0x09 || b > 0x7e) {
        state.desynced = true;
        desyncedNow = true;
        out.push(b);
        for (let r = i + 1; r < chunk.length; r++) out.push(chunk[r]);
        break;
      }
      if (b === 0x20) {
        state.httpRegion = "req_path";
        emitNormalizedByte(out, state, b, true);
      } else {
        emitNormalizedByte(out, state, b, true);
      }
      continue;
    }

    if (state.httpRegion === "req_path") {
      if (b === 0x3f) {
        // '?' enters query string
        state.httpRegion = "req_query";
        emitNormalizedByte(out, state, b, true);
      } else if (b === 0x20) {
        state.httpRegion = "req_ver";
        emitNormalizedByte(out, state, b, true);
      } else if (b === 0x0a) {
        state.httpRegion = "headers";
        state.lastWasSpace = false;
        out.push(b);
      } else if (b === 0x25) {
        state.pendingPercent = "%";
      } else {
        // '+' in path portion is left unchanged (Section V.2.e)
        emitNormalizedByte(out, state, b, true);
      }
      continue;
    }

    if (state.httpRegion === "req_query") {
      if (b === 0x20) {
        state.httpRegion = "req_ver";
        emitNormalizedByte(out, state, b, true);
      } else if (b === 0x0a) {
        state.httpRegion = "headers";
        state.lastWasSpace = false;
        out.push(b);
      } else if (b === 0x25) {
        state.pendingPercent = "%";
      } else if (b === 0x2b) {
        // '+' in query string decoded as space (Section V.2.e)
        emitNormalizedByte(out, state, 0x20, true);
      } else {
        emitNormalizedByte(out, state, b, true);
      }
      continue;
    }

    if (state.httpRegion === "req_ver") {
      if (b === 0x0a) {
        state.httpRegion = "headers";
        state.headerLineBuf = "";
        state.lastWasSpace = false;
        out.push(b);
      } else if (b === 0x0d) {
        state.lastWasSpace = false;
        out.push(b);
      } else {
        emitNormalizedByte(out, state, b, true);
      }
      continue;
    }

    if (state.httpRegion === "headers") {
      if (b === 0x25) {
        state.pendingPercent = "%";
        continue;
      }
      if (b === 0x0d) {
        out.push(b);
        continue;
      }
      if (b === 0x0a) {
        out.push(b);
        state.lastWasSpace = false;
        const line = state.headerLineBuf.trim().toLowerCase();
        state.headerLineBuf = "";

        if (line === "") {
          // End of HTTP headers
          if (state.isFormBody && state.contentLengthRemaining > 0) {
            state.httpRegion = "body_form";
          } else if (state.contentLengthRemaining > 0) {
            state.httpRegion = "body_raw";
          } else {
            // No body (e.g. GET / HEAD with no Content-Length): ready for next keep-alive request
            state.httpRegion = "req_method";
            state.isFormBody = false;
            state.contentLengthRemaining = -1;
          }
        } else {
          if (line.startsWith("content-type:") && line.includes("application/x-www-form-urlencoded")) {
            state.isFormBody = true;
          } else if (line.startsWith("content-length:")) {
            const parsedLen = parseInt(line.slice("content-length:".length).trim(), 10);
            if (!Number.isNaN(parsedLen) && parsedLen >= 0) {
              state.contentLengthRemaining = parsedLen;
            }
          }
        }
        continue;
      }

      if (state.headerLineBuf.length < 512) {
        state.headerLineBuf += String.fromCharCode(b);
      }
      emitNormalizedByte(out, state, b, true);
    }
  }

  return { bytes: new Uint8Array(out), desyncedNow };
}
