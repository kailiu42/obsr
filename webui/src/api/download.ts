export function downloadBlob(blob: Blob, filename: string) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(blob);
  link.href = url;
  link.download = filename;
  link.click();
  // Let the browser start consuming the blob before releasing its URL.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
