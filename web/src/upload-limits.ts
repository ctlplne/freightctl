// The largest file this server accepts is in the signed-in session, so the
// browser can refuse an oversized file before computing its fingerprint or
// sending a byte. The refusal names both sizes and the two ways forward
// (a smaller file, or a higher limit from an administrator), instead of the
// generic "admission limit reached" text, which points at existing work
// that is not the problem.

export class FileTooLarge extends Error {
  constructor(
    readonly size: number,
    readonly max: number,
  ) {
    super("file_too_large");
    this.name = "FileTooLarge";
  }
}

// One decimal in the largest unit that keeps the number at least 1, plus the
// exact byte count, so two sizes that round alike still read differently.
export function byteSize(n: number): string {
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = n,
    unit = "B";
  for (const next of units) {
    if (value < 1024) break;
    value /= 1024;
    unit = next;
  }
  const exact = `${n.toLocaleString("en-US")} ${n === 1 ? "byte" : "bytes"}`;
  return unit === "B" ? exact : `${value.toFixed(1)} ${unit} (${exact})`;
}

export function fileTooLargeMessage(size: number, max: number): string {
  return `This file is ${byteSize(size)}, but this server accepts files up to ${byteSize(max)}. Choose a smaller file, or ask an administrator to raise the limit.`;
}
