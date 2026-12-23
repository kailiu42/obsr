export const textPreviewLimit = 2 * 1024 * 1024;

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function decodeText(bytes: ArrayBuffer): string | null {
  if (bytes.byteLength > textPreviewLimit) return null;
  try {
    const text = utf8.decode(bytes);
    return text.includes("\0") ? null : text;
  } catch {
    return null;
  }
}
