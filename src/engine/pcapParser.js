/**
 * Standard libpcap (.pcap) Binary File Parser
 *
 * Allows uploading real Wireshark/tcpdump .pcap captures directly in the browser
 * and replaying every Ethernet II frame through the DPI engine (with checksum
 * validation auto-handled per policy).
 */

export function parsePcapBuffer(arrayBuffer) {
  const view = new DataView(arrayBuffer);
  if (arrayBuffer.byteLength < 24) {
    throw new Error("File is too small to be a valid .pcap capture");
  }

  const magic = view.getUint32(0, false);
  let littleEndian;
  if (magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1) {
    littleEndian = true;
  } else if (magic === 0xa1b2c3d4 || magic === 0xa1b23c4d) {
    littleEndian = false;
  } else {
    throw new Error(
      `Unsupported PCAP magic 0x${magic.toString(16)} (expected classic libpcap format)`
    );
  }

  const networkLinkType = view.getUint32(20, littleEndian);
  const frames = [];
  let offset = 24;

  while (offset + 16 <= arrayBuffer.byteLength) {
    const tsSec = view.getUint32(offset, littleEndian);
    const tsSub = view.getUint32(offset + 4, littleEndian);
    const inclLen = view.getUint32(offset + 8, littleEndian);
    offset += 16;

    if (offset + inclLen > arrayBuffer.byteLength) break;
    const raw = new Uint8Array(arrayBuffer, offset, inclLen);
    frames.push({
      frame: new Uint8Array(raw),
      timestamp: tsSec * 1000 + Math.floor(tsSub / 1000),
      linkType: networkLinkType,
    });
    offset += inclLen;
  }

  return { linkType: networkLinkType, frames };
}
