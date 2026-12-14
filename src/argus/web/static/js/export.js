// Download the report the browser already received; the server disk is never touched.

/** "my repo" -> "my_repo.argus" (only safe filename characters). */
export function reportBaseName(targetPath) {
  const cleaned = String(targetPath ?? "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^[._]+/, "");
  return `${cleaned.slice(0, 80) || "scan"}.argus`;
}

export function reportJsonText(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function downloadText(text, filename, mimeType) {
  const blob = new Blob([text], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.hidden = true;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
