/**
 * Bounded Regex & Byte-Pattern Parser (RevTab.pdf Section V.3.b)
 *
 * Converts literal byte signatures or bounded regular expressions into an AST.
 * Explicitly rejects unbounded repetition (*, +, {m,}) to prevent DFA state explosion.
 */

export class BoundedRegexError extends Error {
  constructor(message, signatureId = null) {
    super(message);
    this.name = "BoundedRegexError";
    this.signatureId = signatureId;
  }
}

const MAX_BOUNDED_REPEAT = 32;

function makeByteSet(predicate) {
  const mask = new Uint8Array(256);
  for (let b = 0; b < 256; b++) {
    if (predicate(b)) mask[b] = 1;
  }
  return mask;
}

function singleByteSet(byteVal) {
  const mask = new Uint8Array(256);
  mask[byteVal & 0xff] = 1;
  return mask;
}

function anyByteSet() {
  const mask = new Uint8Array(256);
  mask.fill(1);
  return mask;
}

/**
 * Decode a literal signature string into raw byte values.
 * Supports \xHH hex escapes (e.g. \x90\x90\x90\x90) and \\ literal backslash.
 */
export function literalToBytes(pattern) {
  const bytes = [];
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] === "\\" && i + 1 < pattern.length) {
      const next = pattern[i + 1];
      if (next === "x" && i + 3 < pattern.length) {
        const hex = pattern.slice(i + 2, i + 4);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          bytes.push(parseInt(hex, 16));
          i += 3;
          continue;
        }
      } else if (next === "n") {
        bytes.push(0x0a);
        i += 1;
        continue;
      } else if (next === "r") {
        bytes.push(0x0d);
        i += 1;
        continue;
      } else if (next === "t") {
        bytes.push(0x09);
        i += 1;
        continue;
      } else if (next === "\\") {
        bytes.push(0x5c);
        i += 1;
        continue;
      }
    }
    bytes.push(pattern.charCodeAt(i) & 0xff);
  }
  return bytes;
}

/**
 * Parse a signature pattern into an AST suitable for Thompson NFA-ε construction.
 * AST nodes:
 *   - { type: "bytes", mask: Uint8Array(256), label: string }
 *   - { type: "concat", parts: Node[] }
 *   - { type: "alt", options: Node[] }
 *   - { type: "epsilon" }
 */
export function parseSignaturePattern(pattern, isRegex = false, sigId = null) {
  if (!pattern || pattern.length === 0) {
    throw new BoundedRegexError("Empty signature pattern is not allowed", sigId);
  }

  if (!isRegex) {
    const bytes = literalToBytes(pattern);
    if (bytes.length === 0) {
      throw new BoundedRegexError("Pattern decoded to zero bytes", sigId);
    }
    const parts = bytes.map((b) => ({
      type: "bytes",
      mask: singleByteSet(b),
      label: formatByteLabel(b),
    }));
    return parts.length === 1 ? parts[0] : { type: "concat", parts };
  }

  let pos = 0;
  const len = pattern.length;

  function peek() {
    return pos < len ? pattern[pos] : null;
  }

  function parseAlt() {
    const options = [parseConcat()];
    while (peek() === "|") {
      pos++;
      options.push(parseConcat());
    }
    return options.length === 1 ? options[0] : { type: "alt", options };
  }

  function parseConcat() {
    const parts = [];
    while (pos < len && peek() !== ")" && peek() !== "|") {
      parts.push(parseQuantified());
    }
    if (parts.length === 0) return { type: "epsilon" };
    return parts.length === 1 ? parts[0] : { type: "concat", parts };
  }

  function parseQuantified() {
    let atom = parseAtom();
    while (pos < len) {
      const ch = peek();
      if (ch === "*" || ch === "+") {
        throw new BoundedRegexError(
          `Unbounded repetition '${ch}' is rejected by DPI compiler (Section V.3.b); use bounded {m,n}`,
          sigId
        );
      } else if (ch === "?") {
        pos++;
        atom = { type: "alt", options: [atom, { type: "epsilon" }] };
      } else if (ch === "{") {
        const closeIdx = pattern.indexOf("}", pos);
        if (closeIdx === -1) {
          throw new BoundedRegexError("Unclosed quantifier '{'", sigId);
        }
        const spec = pattern.slice(pos + 1, closeIdx);
        const match = spec.match(/^(\d+)(?:,(\d*))?$/);
        if (!match) {
          throw new BoundedRegexError(`Invalid quantifier '{${spec}}'`, sigId);
        }
        const min = parseInt(match[1], 10);
        const hasComma = match[2] !== undefined;
        if (hasComma && match[2] === "") {
          throw new BoundedRegexError(
            `Unbounded repetition '{${min},}' is rejected by DPI compiler (Section V.3.b)`,
            sigId
          );
        }
        const max = hasComma ? parseInt(match[2], 10) : min;
        if (max < min || max > MAX_BOUNDED_REPEAT) {
          throw new BoundedRegexError(
            `Quantifier '{${spec}}' out of bounds (max ${MAX_BOUNDED_REPEAT})`,
            sigId
          );
        }
        pos = closeIdx + 1;
        atom = expandBoundedRepeat(atom, min, max);
      } else {
        break;
      }
    }
    return atom;
  }

  function expandBoundedRepeat(node, min, max) {
    const parts = [];
    for (let i = 0; i < min; i++) {
      parts.push(cloneAst(node));
    }
    for (let i = min; i < max; i++) {
      parts.push({ type: "alt", options: [cloneAst(node), { type: "epsilon" }] });
    }
    if (parts.length === 0) return { type: "epsilon" };
    return parts.length === 1 ? parts[0] : { type: "concat", parts };
  }

  function parseAtom() {
    const ch = peek();
    if (ch === "(") {
      pos++;
      const inner = parseAlt();
      if (peek() !== ")") {
        throw new BoundedRegexError("Unclosed group '('", sigId);
      }
      pos++;
      return inner;
    }
    if (ch === "[") {
      return parseCharClass();
    }
    if (ch === ".") {
      pos++;
      return { type: "bytes", mask: anyByteSet(), label: "." };
    }
    if (ch === "\\") {
      return parseEscape();
    }
    if (ch === "*" || ch === "+" || ch === "?" || ch === "{") {
      throw new BoundedRegexError(`Nothing to repeat before '${ch}'`, sigId);
    }
    pos++;
    const b = ch.charCodeAt(0) & 0xff;
    return { type: "bytes", mask: singleByteSet(b), label: formatByteLabel(b) };
  }

  function parseEscape() {
    pos++; // consume '\'
    if (pos >= len) {
      throw new BoundedRegexError("Trailing backslash", sigId);
    }
    const ch = pattern[pos++];
    if (ch === "x" && pos + 2 <= len) {
      const hex = pattern.slice(pos, pos + 2);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        pos += 2;
        const b = parseInt(hex, 16);
        return { type: "bytes", mask: singleByteSet(b), label: `\\x${hex.toLowerCase()}` };
      }
    }
    if (ch === "d") return { type: "bytes", mask: makeByteSet((b) => b >= 48 && b <= 57), label: "\\d" };
    if (ch === "s") {
      return {
        type: "bytes",
        mask: makeByteSet((b) => b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d),
        label: "\\s",
      };
    }
    if (ch === "w") {
      return {
        type: "bytes",
        mask: makeByteSet(
          (b) => (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b === 95
        ),
        label: "\\w",
      };
    }
    if (ch === "n") return { type: "bytes", mask: singleByteSet(0x0a), label: "\\n" };
    if (ch === "r") return { type: "bytes", mask: singleByteSet(0x0d), label: "\\r" };
    if (ch === "t") return { type: "bytes", mask: singleByteSet(0x09), label: "\\t" };
    const b = ch.charCodeAt(0) & 0xff;
    return { type: "bytes", mask: singleByteSet(b), label: formatByteLabel(b) };
  }

  function parseCharClass() {
    const startPos = pos;
    pos++; // consume '['
    let negated = false;
    if (peek() === "^") {
      negated = true;
      pos++;
    }
    const mask = new Uint8Array(256);
    let closed = false;
    while (pos < len) {
      if (peek() === "]" && pos > startPos + (negated ? 2 : 1)) {
        pos++;
        closed = true;
        break;
      }
      const startByte = readClassByte();
      if (peek() === "-" && pos + 1 < len && pattern[pos + 1] !== "]") {
        pos++; // consume '-'
        const endByte = readClassByte();
        const lo = Math.min(startByte, endByte);
        const hi = Math.max(startByte, endByte);
        for (let b = lo; b <= hi; b++) mask[b] = 1;
      } else {
        mask[startByte] = 1;
      }
    }
    if (!closed) {
      throw new BoundedRegexError("Unclosed character class '['", sigId);
    }
    if (negated) {
      for (let b = 0; b < 256; b++) mask[b] = mask[b] ? 0 : 1;
    }
    return { type: "bytes", mask, label: pattern.slice(startPos, pos) };
  }

  function readClassByte() {
    if (peek() === "\\") {
      pos++;
      const ch = pattern[pos++];
      if (ch === "x" && pos + 2 <= len) {
        const hex = pattern.slice(pos, pos + 2);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          pos += 2;
          return parseInt(hex, 16);
        }
      }
      if (ch === "n") return 0x0a;
      if (ch === "r") return 0x0d;
      if (ch === "t") return 0x09;
      return ch.charCodeAt(0) & 0xff;
    }
    return pattern[pos++].charCodeAt(0) & 0xff;
  }

  const ast = parseAlt();
  if (pos !== len) {
    throw new BoundedRegexError(`Unexpected token '${pattern[pos]}' at position ${pos}`, sigId);
  }
  return ast;
}

function cloneAst(node) {
  if (node.type === "bytes") {
    return { type: "bytes", mask: new Uint8Array(node.mask), label: node.label };
  }
  if (node.type === "concat") {
    return { type: "concat", parts: node.parts.map(cloneAst) };
  }
  if (node.type === "alt") {
    return { type: "alt", options: node.options.map(cloneAst) };
  }
  return { type: "epsilon" };
}

export function formatByteLabel(b) {
  if (b >= 0x20 && b <= 0x7e) return String.fromCharCode(b);
  return `\\x${b.toString(16).padStart(2, "0")}`;
}
