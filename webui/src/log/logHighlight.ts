const highlightLimit = 4096;
const phases = ["%prep", "%build", "%install"];
const ansiTones = [
  "ansi-black",
  "ansi-red",
  "ansi-green",
  "ansi-yellow",
  "ansi-blue",
  "ansi-magenta",
  "ansi-cyan",
  "ansi-gray",
] as const;

type AnsiTone = (typeof ansiTones)[number];
type MessageTone =
  "phase" | "processing" | "artifact" | "command" | "warning" | "error";
type Paint = { tone?: AnsiTone; bold: boolean };
type LogFragment = {
  text: string;
  tone?: MessageTone | AnsiTone | "timestamp";
  bold?: boolean;
};

function digit(code: number) {
  return code >= 48 && code <= 57;
}

function space(char: string | undefined) {
  return char === " " || char === "\t";
}

function word(code: number) {
  const lower = code | 32;
  return (lower >= 97 && lower <= 122) || digit(code) || code === 95;
}

function timestampEnd(line: string) {
  if (line[0] !== "[") return 0;
  let i = 1;
  while (space(line[i])) i++;
  const start = i;
  while (digit(line.charCodeAt(i))) i++;
  if (i === start) return 0;
  if (line[i] === ".") {
    const fraction = ++i;
    while (digit(line.charCodeAt(i))) i++;
    if (i === fraction) return 0;
  }
  return line.startsWith("s]", i) ? i + 2 : 0;
}

function asciiMatches(line: string, start: number, lower: string) {
  for (let i = 0; i < lower.length; i++) {
    const code = line.charCodeAt(start + i);
    const expected = lower.charCodeAt(i);
    if (
      code !== expected &&
      !(expected >= 97 && expected <= 122 && (code | 32) === expected)
    ) {
      return false;
    }
  }
  return true;
}

function messageTone(line: string, start: number): MessageTone | undefined {
  while (space(line[start])) start++;
  if (line.startsWith("+ ", start)) return "command";
  if (line.startsWith("Processing files:", start)) return "processing";
  if (line.startsWith("Wrote:", start)) return "artifact";
  const phaseStart = line.startsWith("Executing(", start) ? start + 10 : start;
  if (line[phaseStart] === "%") {
    for (const phase of phases) {
      if (
        line.startsWith(phase, phaseStart) &&
        !word(line.charCodeAt(phaseStart + phase.length))
      ) {
        return "phase";
      }
    }
  }

  // Diagnostics may start after a filename/tool prefix. The first diagnostic
  // label wins; its message can itself quote a different label.
  for (let i = start; i < line.length; i++) {
    if (i !== start && word(line.charCodeAt(i - 1))) continue;
    switch (line[i]) {
      case "B":
      case "b":
        if (
          asciiMatches(line, i, "bad exit status") &&
          !word(line.charCodeAt(i + 15))
        )
          return "error";
        break;
      case "E":
      case "e":
        if (
          asciiMatches(line, i, "error") &&
          (line[i + 5] === ":" ||
            (i === start && !word(line.charCodeAt(i + 5))))
        )
          return "error";
        break;
      case "F":
        if (line.startsWith("FAILED", i) && !word(line.charCodeAt(i + 6))) {
          return "error";
        }
        // "fatal error:" is detected at its "error:" word.
        break;
      case "R":
      case "r":
        if (asciiMatches(line, i, "rpm build errors:")) return "error";
        break;
      case "W":
      case "w":
        if (asciiMatches(line, i, "warning") && !word(line.charCodeAt(i + 7)))
          return "warning";
    }
  }
}

// Keep non-SGR and incomplete escape sequences as literal text. Only an
// actual SGR command can disappear or change paint; each row starts neutral.
function visibleText(
  line: string,
  sgr?: (offset: number, start: number, end: number) => void,
) {
  if (!line.includes("\x1b[") && !line.includes("\x9b")) return line;
  let text = "";
  let start = 0;
  for (let i = 0; i < line.length; i++) {
    const prefix = line[i] === "\x9b" ? 1 : line.startsWith("\x1b[", i) ? 2 : 0;
    if (!prefix) continue;
    const params = i + prefix;
    let end = params;
    while (
      digit(line.charCodeAt(end)) ||
      line[end] === ";" ||
      line[end] === ":"
    )
      end++;
    if (line[end] !== "m") {
      i = end - 1;
      continue;
    }
    text += line.slice(start, i);
    sgr?.(text.length, params, end);
    i = end;
    start = end + 1;
  }
  return start ? text + line.slice(start) : line;
}

function applySgr(paint: Paint, line: string, start: number, end: number) {
  let skip = 0;
  do {
    let value = 0;
    let compound = false;
    while (start < end && line[start] !== ";") {
      if (line[start] === ":") compound = true;
      else value = Math.min(100, 10 * value + line.charCodeAt(start) - 48);
      start++;
    }
    // Extended colors are ignored as a unit: 31 in a palette index or an
    // RGB channel is data, not an independent "set red" command.
    if (skip === -1) skip = value === 2 ? 3 : value === 5 ? 1 : 0;
    else if (skip) skip--;
    else if (!compound) {
      if (value === 38 || value === 48 || value === 58) skip = -1;
      else if (value === 1) paint.bold = true;
      else if (value === 22) paint.bold = false;
      else if (value === 39) paint.tone = undefined;
      else if (value === 0) {
        paint.tone = undefined;
        paint.bold = false;
      } else if (value >= 30 && value <= 37) paint.tone = ansiTones[value - 30];
      else if (value >= 90 && value <= 97) paint.tone = ansiTones[value - 90];
    }
  } while (start++ < end);
}

function exceedsHighlightLimit(line: string) {
  if (line.length > highlightLimit) return true;
  if (line.length * 3 <= highlightLimit) return false;
  // Every code unit contributes at least one byte. A surrogate pair adds
  // two more bytes on top of its two code units.
  let bytes = line.length;
  for (const char of line) {
    const code = char.codePointAt(0)!;
    bytes += code < 0x80 ? 0 : code < 0x800 ? 1 : 2;
    if (bytes > highlightLimit) return true;
  }
  return false;
}

export function isLogError(line: string) {
  const text = visibleText(line);
  return messageTone(text, timestampEnd(text)) === "error";
}

export function highlightLogLine(line: string): string | LogFragment[] {
  if (exceedsHighlightLimit(line)) return line;
  let changes: (Paint & { offset: number })[] | undefined;
  let paint: Paint | undefined;
  const text = visibleText(line, (offset, start, end) => {
    paint ??= { bold: false };
    const { tone, bold } = paint;
    applySgr(paint, line, start, end);
    if (paint.tone !== tone || paint.bold !== bold) {
      (changes ??= []).push({ offset, ...paint });
    }
  });
  const timestamp = timestampEnd(text);
  const tone = messageTone(text, timestamp);
  if (!timestamp && !tone && !changes) return text;

  const fragments: LogFragment[] = [];
  if (timestamp) {
    fragments.push({ text: text.slice(0, timestamp), tone: "timestamp" });
  }
  let start = timestamp;
  let active: Paint | undefined;
  function push(end: number) {
    if (end <= start) return;
    fragments.push({
      text: text.slice(start, end),
      tone: active?.tone ?? tone,
      bold: active?.bold,
    });
    start = end;
  }
  for (const change of changes ?? []) {
    push(change.offset);
    active = change;
  }
  push(text.length);
  return fragments;
}
