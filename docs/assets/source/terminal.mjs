// Records the demo on a local fork and renders the run as an animated terminal, docs/assets/demo.svg.
//
//   (cd demo && npm run fork)                     # in another terminal
//   node docs/assets/source/terminal.mjs record   # runs the demo in a pseudo-terminal (macOS script(1))
//   node docs/assets/source/terminal.mjs render   # demo-run.jsonl -> ../demo.svg
//
// The picture is the recorded output, with three liberties: hashes and addresses are shortened, long lines wrap
// at COLS, and the pauses are shortened (the 15-second budget window most of all).
import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const CAPTURE = join(here, 'demo-run.jsonl');
const OUTPUT = join(here, '..', 'demo.svg');

if (process.argv[2] === 'record') await record();
else if (process.argv[2] === 'render') render();
else {
  console.error('usage: node docs/assets/source/terminal.mjs record|render');
  process.exit(2);
}

async function record() {
  const demo = spawn('script', ['-q', '/dev/null', 'bash', '-c', 'DEMO_MODE=local node src/demo.ts'], {
    cwd: join(here, '../../../demo'),
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const start = Date.now();
  const lines = [];
  for await (const line of createInterface({ input: demo.stdout, crlfDelay: Infinity })) {
    lines.push(JSON.stringify([Date.now() - start, line.replace(/\r$/, '')]));
    process.stdout.write(line + '\n');
  }
  writeFileSync(CAPTURE, lines.join('\n') + '\n');
  console.log(`${lines.length} lines -> ${CAPTURE}`);
}

function render() {
  // Layout, in SVG pixels.
  const COLS = 108; // characters per row before a line wraps
  const ROWS = 24; // rows the window shows before it scrolls
  const CHAR = 7.83; // advance of a 13px monospace character
  const LINE = 19;
  const PAD = 22;
  const BAR = 38;
  const WIDTH = Math.ceil(PAD * 2 + COLS * CHAR);
  const HEIGHT = BAR + PAD + ROWS * LINE + PAD - 6;

  // Timing, in milliseconds of the animation.
  const PROMPT = 'npm run demo:local';
  const TYPE = 55; // per character of the command
  const GAP_MAX = 900; // the longest pause between two lines
  const GAP_MIN = 45; // lines printed together still appear one after another
  const STEP_PAUSE = 650; // before each numbered step
  const TICK = 230; // per second of the countdown to the next budget window
  const HOLD = 5000; // the finished run stays on screen this long before the loop starts again

  const recorded = readFileSync(CAPTURE, 'utf8')
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line))
    // Control characters other than the colour codes' ESC have no place in XML; script(1) echoes ^D and backspaces.
    .map(([time, text]) => [time, text.replace(/[\x00-\x08\x0b-\x1a\x1c-\x1f\x7f]/g, '')])
    .filter(([, text]) => plain(text).trim() !== '^D')
    // The countdown starts with a carriage return, which the recording took for an empty line of its own.
    .filter(([, text], i, all) => plain(text) !== '' || !/next window in/.test(plain(all[i + 1]?.[1] ?? '')));

  // Each element is one row of text that appears at `at` and, if `until` is set, goes at that time.
  const elements = [];
  let row = 0;
  let clock = 0;
  const promptRow = row++;
  const typed = [...PROMPT].map((char, i) => ({ char, at: 300 + i * TYPE }));
  clock = 300 + PROMPT.length * TYPE + 450;

  let previous = recorded[0][0];
  let countdown = null; // the row the countdown overwrites, and the element shown in it
  for (const [time, raw] of recorded) {
    const text = shorten(raw);
    const visible = plain(text);
    let gap = Math.min(Math.max(time - previous, GAP_MIN), GAP_MAX);
    previous = time;
    if (/^\[\d+\]/.test(visible.trim())) gap = Math.max(gap, STEP_PAUSE);
    if (/next window in \d+s/.test(visible)) {
      clock += countdown ? TICK : gap;
      if (countdown) countdown.last.until = clock;
      else countdown = { row: row++ };
      countdown.last = { row: countdown.row, at: clock, segments: parse(text.trimEnd()) };
      elements.push(countdown.last);
      continue;
    }
    if (countdown && visible.trim() === '') {
      // The demo clears the countdown with spaces; what it prints next takes the countdown's row.
      clock += TICK;
      countdown.last.until = clock;
      countdown.free = true;
      continue;
    }
    clock += gap;
    let first = true;
    for (const segments of wrap(parse(text), COLS)) {
      let at = clock;
      let target;
      if (countdown?.free && first) {
        target = countdown.row;
        countdown = null;
      } else target = row++;
      elements.push({ row: target, at, segments });
      first = false;
    }
  }
  const lastRow = row++;
  const end = clock + 400;
  const total = end + HOLD;

  // The window scrolls by a row whenever a row below its bottom appears.
  const scrolls = [];
  let shown = ROWS;
  for (const element of [...elements].sort((a, b) => a.at - b.at)) {
    while (element.row >= shown) {
      scrolls.push({ at: element.at, offset: (shown - ROWS + 1) * LINE });
      shown++;
    }
  }
  if (lastRow >= shown) scrolls.push({ at: end, offset: (lastRow - ROWS + 1) * LINE });

  const pct = (ms) => ((ms / total) * 100).toFixed(3);
  const css = [];
  const keyframes = (name, at, until) =>
    until === undefined
      ? `@keyframes ${name}{0%{opacity:0}${pct(at)}%{opacity:1}100%{opacity:1}}`
      : `@keyframes ${name}{0%{opacity:0}${pct(at)}%{opacity:1}${pct(until)}%{opacity:0}100%{opacity:0}}`;

  const rowsSvg = [];
  const y = (r) => BAR + PAD + 13 + r * LINE;
  typed.forEach(({ char, at }, i) => {
    css.push(keyframes(`c${i}`, at));
  });
  rowsSvg.push(
    `<text x="${PAD}" y="${y(promptRow)}"><tspan class="cy b">$ </tspan>${typed
      .map(({ char }, i) => `<tspan style="animation-name:c${i}" class="t">${escape(char)}</tspan>`)
      .join('')}</text>`,
  );
  elements.forEach((element, i) => {
    css.push(keyframes(`e${i}`, element.at, element.until));
    rowsSvg.push(
      `<text x="${PAD}" y="${y(element.row)}" class="t" style="animation-name:e${i}">${element.segments
        .map(({ text, style }) => (style ? `<tspan class="${style}">${escape(text)}</tspan>` : escape(text)))
        .join('')}</text>`,
    );
  });
  css.push(keyframes('done', end));
  rowsSvg.push(
    `<g class="t" style="animation-name:done"><text x="${PAD}" y="${y(lastRow)}"><tspan class="cy b">$ </tspan></text>` +
      `<rect class="cursor" x="${PAD + 2 * CHAR}" y="${y(lastRow) - 12}" width="${CHAR}" height="15"/></g>`,
  );

  let scroll = '0%{transform:translateY(0)}';
  let offset = 0;
  for (const step of scrolls) {
    scroll += `${pct(step.at)}%{transform:translateY(${-offset}px)}${pct(step.at + 90)}%{transform:translateY(${-step.offset}px)}`;
    offset = step.offset;
  }
  scroll += `100%{transform:translateY(${-offset}px)}`;
  css.push(`@keyframes scroll{${scroll}}`);

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${WIDTH} ${HEIGHT}" width="${WIDTH}" height="${HEIGHT}" role="img" aria-labelledby="title">
<title id="title">A recorded run of the Capweir demo: a Safe vault with an ECDSA and a post-quantum key gives an AI agent a capped pocket; the agent pays for data over x402 until its window's budget runs out, the keeper refills it in the next window, and the owner freezes everything with the post-quantum key alone.</title>
<style>
text{font:13px ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;fill:#d7ddf5;white-space:pre}
.t{opacity:0;animation-duration:${(total / 1000).toFixed(2)}s;animation-iteration-count:infinite;animation-timing-function:step-end}
.scroll{animation:scroll ${(total / 1000).toFixed(2)}s linear infinite}
.b{font-weight:700}.d{fill:#7d89b0}.g{fill:#3ddc97}.r{fill:#ff6b81}.y{fill:#ffc145}.cy{fill:#5ed7ff}
.cursor{fill:#5ed7ff;animation:blink 1s step-end infinite}
@keyframes blink{50%{opacity:0}}
${css.join('\n')}
</style>
<defs>
<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#0d1328"/><stop offset="1" stop-color="#080d1b"/></linearGradient>
<clipPath id="screen"><rect x="0" y="${BAR + PAD - 3}" width="${WIDTH}" height="${ROWS * LINE + 6}"/></clipPath>
</defs>
<rect x="0.5" y="0.5" width="${WIDTH - 1}" height="${HEIGHT - 1}" rx="12" fill="url(#bg)" stroke="#232c4d"/>
<path d="M0.5 ${BAR}H${WIDTH - 0.5}" stroke="#1c2443"/>
<circle cx="22" cy="${BAR / 2}" r="6" fill="#ff5f57"/><circle cx="42" cy="${BAR / 2}" r="6" fill="#febc2e"/><circle cx="62" cy="${BAR / 2}" r="6" fill="#28c840"/>
<text x="${WIDTH / 2}" y="${BAR / 2 + 4.5}" text-anchor="middle" class="d" style="font-size:12px">capweir/demo · local Base Sepolia fork · recorded run, pauses shortened</text>
<g clip-path="url(#screen)"><g class="scroll">
${rowsSvg.join('\n')}
</g></g>
</svg>
`;
  writeFileSync(OUTPUT, svg);
  console.log(`${elements.length} rows, ${(total / 1000).toFixed(1)} s loop, ${svg.length} bytes -> ${OUTPUT}`);
}

/** The text without its colour codes. */
function plain(text) {
  return text.replace(/\x1b\[[0-9;]*m/g, '');
}

/** Hashes and addresses at a length that fits the window: 0x7225044b…c745, 0xAE4c…B6B2. */
function shorten(text) {
  return text
    .replace(/0x([0-9a-fA-F]{8})[0-9a-fA-F]{52}([0-9a-fA-F]{4})\b/g, '0x$1…$2')
    .replace(/0x([0-9a-fA-F]{4})[0-9a-fA-F]{32}([0-9a-fA-F]{4})\b/g, '0x$1…$2')
    .replace(/([✔✖])/g, '$1︎');
}

/** Splits a line at its colour codes into runs of text, each with the classes of its style. */
function parse(text) {
  const segments = [];
  let state = { bold: false, dim: false, color: '' };
  const colors = { 31: 'r', 32: 'g', 33: 'y', 36: 'cy' };
  for (const part of text.split(/(\x1b\[[0-9;]*m)/)) {
    const code = /^\x1b\[([0-9;]*)m$/.exec(part);
    if (code) {
      for (const n of code[1].split(';').map(Number)) {
        if (n === 0) state = { bold: false, dim: false, color: '' };
        else if (n === 1) state = { ...state, bold: true };
        else if (n === 2) state = { ...state, dim: true };
        else if (colors[n]) state = { ...state, color: colors[n] };
      }
      continue;
    }
    if (!part) continue;
    const style = [state.bold && 'b', state.dim && !state.color && 'd', state.color].filter(Boolean).join(' ');
    segments.push({ text: part, style });
  }
  return segments;
}

/** Wraps styled runs into rows of at most `cols` characters, continuing under the text after the line's bullet. */
function wrap(segments, cols) {
  const chars = segments.flatMap(({ text, style }) => [...text].map((char) => ({ char, style })));
  const width = (list) => list.filter(({ char }) => char !== '︎').length;
  if (width(chars) <= cols) return [segments];
  const bullet = /^\s*(?:\S︎?\s)?/.exec(chars.map(({ char }) => char).join(''))[0].length;
  const lead = width(chars.slice(0, bullet));
  const indent = Math.min(lead, 12);
  const rows = [];
  let rest = chars;
  let prefix = 0;
  while (width(rest) + prefix > cols) {
    let cut = cols - prefix;
    while (cut > 0 && rest[cut].char !== ' ') cut--;
    if (cut === 0) cut = cols - prefix;
    rows.push([...Array(prefix).fill({ char: ' ', style: '' }), ...rest.slice(0, cut)]);
    rest = rest.slice(cut).slice(rest[cut]?.char === ' ' ? 1 : 0);
    prefix = indent;
  }
  rows.push([...Array(prefix).fill({ char: ' ', style: '' }), ...rest]);
  return rows.map((row) => {
    const merged = [];
    for (const { char, style } of row) {
      const last = merged.at(-1);
      if (last && last.style === style) last.text += char;
      else merged.push({ text: char, style });
    }
    return merged;
  });
}

function escape(text) {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
