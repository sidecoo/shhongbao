/**
 * Zero-dependency, 100% offline ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M, Versions 1–6).
 *
 * Security & privacy invariants:
 * - Zero external network requests, zero CDN dependencies, CSP-safe pure SVG `<rect>` output.
 * - Supports UTF-8 payloads up to 106 bytes (e.g. `https://shhongbao.sidecoo.com`).
 * - Public share cards must only encode public app URLs — never embed `#v2.` bearer link secrets.
 */

export interface QrMatrix {
  readonly version: number;
  readonly size: number;
  readonly mask: number;
  readonly modules: readonly (readonly boolean[])[];
}

interface VersionSpec {
  readonly version: number;
  readonly size: number;
  readonly dataBytes: number;
  readonly blocks: number;
  readonly dataPerBlock: number;
  readonly ecPerBlock: number;
  readonly align: readonly number[];
}

// ISO/IEC 18004 Table 9 — ECC Level M (15% recovery), uniform block sizes across Versions 1..6.
const VERSION_SPECS_M: readonly VersionSpec[] = [
  { version: 1, size: 21, dataBytes: 16, blocks: 1, dataPerBlock: 16, ecPerBlock: 10, align: [] },
  { version: 2, size: 25, dataBytes: 28, blocks: 1, dataPerBlock: 28, ecPerBlock: 16, align: [6, 18] },
  { version: 3, size: 29, dataBytes: 44, blocks: 1, dataPerBlock: 44, ecPerBlock: 26, align: [6, 22] },
  { version: 4, size: 33, dataBytes: 64, blocks: 2, dataPerBlock: 32, ecPerBlock: 18, align: [6, 26] },
  { version: 5, size: 37, dataBytes: 86, blocks: 2, dataPerBlock: 43, ecPerBlock: 24, align: [6, 30] },
  { version: 6, size: 41, dataBytes: 108, blocks: 4, dataPerBlock: 27, ecPerBlock: 16, align: [6, 34] },
];

/** GF(256) multiplication with QR primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d). */
function gfMul(a: number, b: number): number {
  let x = a;
  let y = b;
  let acc = 0;
  for (let i = 0; i < 8; i++) {
    if ((y & 1) !== 0) acc ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi !== 0) x ^= 0x1d;
    y >>>= 1;
  }
  return acc;
}

/** Builds Reed-Solomon generator polynomial coefficients (excluding leading x^degree = 1). */
export function rsGeneratorPoly(degree: number): Uint8Array {
  const coeffs = new Uint8Array(degree);
  coeffs[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      coeffs[j] = gfMul(coeffs[j]!, root);
      if (j + 1 < degree) coeffs[j]! ^= coeffs[j + 1]!;
    }
    root = gfMul(root, 0x02);
  }
  return coeffs;
}

/** Computes Reed-Solomon remainder bytes for a data block. */
export function rsComputeRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i]! ^ rem[0]!;
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    for (let j = 0; j < ecCount; j++) {
      rem[j]! ^= gfMul(gen[j]!, factor);
    }
  }
  return rem;
}

/** Computes 15-bit BCH(15,5) format bits for ECC Level M (0b00) and mask pattern 0..7. */
export function formatInfoBitsM(mask: number): number {
  const data = (0b00 << 3) | (mask & 0x7);
  let rem = data;
  for (let i = 0; i < 10; i++) {
    rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function buildCodewords(payload: Uint8Array, spec: VersionSpec): Uint8Array {
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };

  // Byte mode indicator (0100) + 8-bit character count (Versions 1..9) + payload bytes
  pushBits(0b0100, 4);
  pushBits(payload.length, 8);
  for (let i = 0; i < payload.length; i++) pushBits(payload[i]!, 8);

  const capacityBits = spec.dataBytes * 8;
  // Terminator (up to 4 zero bits)
  const termLen = Math.min(4, capacityBits - bits.length);
  for (let i = 0; i < termLen; i++) bits.push(0);
  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0);

  const data = new Uint8Array(spec.dataBytes);
  let byteIdx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j]!;
    data[byteIdx++] = b;
  }
  // Standard pad bytes 0xEC, 0x11
  let padToggle = 0;
  while (byteIdx < spec.dataBytes) {
    data[byteIdx++] = padToggle === 0 ? 0xec : 0x11;
    padToggle ^= 1;
  }

  // Split into uniform RS blocks and interleave data + EC codewords
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  for (let b = 0; b < spec.blocks; b++) {
    const start = b * spec.dataPerBlock;
    const slice = data.subarray(start, start + spec.dataPerBlock);
    dataBlocks.push(slice);
    ecBlocks.push(rsComputeRemainder(slice, spec.ecPerBlock));
  }

  const out = new Uint8Array(spec.blocks * (spec.dataPerBlock + spec.ecPerBlock));
  let pos = 0;
  for (let i = 0; i < spec.dataPerBlock; i++) {
    for (let b = 0; b < spec.blocks; b++) out[pos++] = dataBlocks[b]![i]!;
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (let b = 0; b < spec.blocks; b++) out[pos++] = ecBlocks[b]![i]!;
  }
  return out;
}

function maskPredicate(mask: number, row: number, col: number): boolean {
  switch (mask) {
    case 0:
      return (row + col) % 2 === 0;
    case 1:
      return row % 2 === 0;
    case 2:
      return col % 3 === 0;
    case 3:
      return (row + col) % 3 === 0;
    case 4:
      return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
    case 5:
      return ((row * col) % 2) + ((row * col) % 3) === 0;
    case 6:
      return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
    default:
      return (((row + col) % 2) + ((row * col) % 3)) % 2 === 0;
  }
}

function evaluatePenalty(grid: boolean[][]): number {
  const n = grid.length;
  let score = 0;

  // Rule 1: 5+ consecutive same-color modules in rows/cols
  for (let r = 0; r < n; r++) {
    let runColor = grid[r]![0]!;
    let runLen = 1;
    for (let c = 1; c < n; c++) {
      if (grid[r]![c] === runColor) {
        runLen++;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runColor = grid[r]![c]!;
        runLen = 1;
      }
    }
  }
  for (let c = 0; c < n; c++) {
    let runColor = grid[0]![c]!;
    let runLen = 1;
    for (let r = 1; r < n; r++) {
      if (grid[r]![c] === runColor) {
        runLen++;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runColor = grid[r]![c]!;
        runLen = 1;
      }
    }
  }

  // Rule 2: 2x2 blocks of same color
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = grid[r]![c]!;
      if (v === grid[r]![c + 1] && v === grid[r + 1]![c] && v === grid[r + 1]![c + 1]) {
        score += 3;
      }
    }
  }

  // Rule 4: dark/light balance
  let dark = 0;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (grid[r]![c]) dark++;
    }
  }
  const pct = (dark * 100) / (n * n);
  const k = Math.floor(Math.abs(pct - 50) / 5);
  score += k * 10;

  return score;
}

/** Encodes a UTF-8 string (1..106 bytes) into an ISO/IEC 18004 QR Code matrix (ECC Level M). */
export function encodeQrMatrix(text: string): QrMatrix {
  const payload = new TextEncoder().encode(text);
  const spec = VERSION_SPECS_M.find(s => payload.length <= s.dataBytes - 2);
  if (!spec) {
    throw new Error(`QR payload (${payload.length} bytes) exceeds offline encoder limit (106 bytes).`);
  }

  const size = spec.size;
  const baseModules: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFunction: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  const setFn = (row: number, col: number, dark: boolean) => {
    if (row < 0 || col < 0 || row >= size || col >= size) return;
    baseModules[row]![col] = dark;
    isFunction[row]![col] = true;
  };

  // 1. Timing patterns
  for (let i = 0; i < size; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }

  // 2. Finder patterns + 1-module white separators
  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        const dark = dist !== 2 && dist !== 4;
        setFn(top + dr, left + dc, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // 3. Alignment patterns (skipping overlaps with finders)
  for (const rCenter of spec.align) {
    for (const cCenter of spec.align) {
      const overlapsTopLeft = rCenter === 6 && cCenter === 6;
      const overlapsTopRight = rCenter === 6 && cCenter === size - 7;
      const overlapsBottomLeft = rCenter === size - 7 && cCenter === 6;
      if (overlapsTopLeft || overlapsTopRight || overlapsBottomLeft) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFn(rCenter + dr, cCenter + dc, dist !== 1);
        }
      }
    }
  }

  // 4. Reserve format information modules + mandatory dark module
  const drawFormatBits = (grid: boolean[][], mask: number, markFunction: boolean) => {
    const bits = formatInfoBitsM(mask);
    const put = (r: number, c: number, dark: boolean) => {
      grid[r]![c] = dark;
      if (markFunction) isFunction[r]![c] = true;
    };
    // First copy around top-left finder
    for (let i = 0; i <= 5; i++) put(i, 8, ((bits >>> i) & 1) !== 0);
    put(7, 8, ((bits >>> 6) & 1) !== 0);
    put(8, 8, ((bits >>> 7) & 1) !== 0);
    put(8, 7, ((bits >>> 8) & 1) !== 0);
    for (let i = 9; i < 15; i++) put(8, 14 - i, ((bits >>> i) & 1) !== 0);

    // Second copy around top-right and bottom-left finders
    for (let i = 0; i < 8; i++) put(8, size - 1 - i, ((bits >>> i) & 1) !== 0);
    for (let i = 8; i < 15; i++) put(size - 15 + i, 8, ((bits >>> i) & 1) !== 0);
    // Fixed dark module
    put(size - 8, 8, true);
  };
  drawFormatBits(baseModules, 0, true);

  // 5. Place interleaved data + EC codewords in standard 2-column zigzag
  const codewords = buildCodewords(payload, spec);
  let bitIndex = 0;
  const totalDataBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let step = 0; step < size; step++) {
      const row = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const col = right - dx;
        if (isFunction[row]![col]) continue;
        let dark = false;
        if (bitIndex < totalDataBits) {
          dark = ((codewords[bitIndex >>> 3]! >>> (7 - (bitIndex & 7))) & 1) !== 0;
        }
        baseModules[row]![col] = dark;
        bitIndex++;
      }
    }
  }

  // 6. Pick lowest-penalty mask among standard masks 0..7
  let bestMask = 0;
  let bestPenalty = Number.POSITIVE_INFINITY;
  let bestGrid: boolean[][] = baseModules;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = baseModules.map((row, r) =>
      row.map((cell, c) => (isFunction[r]![c] ? cell : cell !== maskPredicate(mask, r, c))),
    );
    drawFormatBits(candidate, mask, false);
    const penalty = evaluatePenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMask = mask;
      bestGrid = candidate;
    }
  }

  return {
    version: spec.version,
    size,
    mask: bestMask,
    modules: bestGrid,
  };
}

/**
 * Renders QR matrix `<rect>` elements placed at `(originX, originY)` with `totalSize` px (including quiet zone).
 * Suitable for embedding directly inside a larger SVG without external requests.
 */
export function renderQrModulesSvgGroup(
  matrix: QrMatrix,
  opts: {
    originX: number;
    originY: number;
    totalSize: number;
    quietModules?: number;
    fg?: string;
    bg?: string;
    cornerRadius?: number;
  },
): string {
  const quiet = opts.quietModules ?? 4;
  const fg = opts.fg ?? "#141210";
  const bg = opts.bg ?? "#FFFDF8";
  const fullCells = matrix.size + quiet * 2;
  const cellSize = opts.totalSize / fullCells;
  const parts: string[] = [
    `<rect x="${opts.originX}" y="${opts.originY}" width="${opts.totalSize}" height="${opts.totalSize}" rx="${opts.cornerRadius ?? 12}" fill="${bg}"/>`,
  ];

  // Combine horizontal runs of dark modules per row for crisp rendering and compact SVG size.
  const cStr = cellSize.toFixed(3);
  for (let r = 0; r < matrix.size; r++) {
    const row = matrix.modules[r]!;
    let c = 0;
    while (c < matrix.size) {
      if (!row[c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < matrix.size && row[c]) c++;
      const x = (opts.originX + (start + quiet) * cellSize).toFixed(3);
      const y = (opts.originY + (r + quiet) * cellSize).toFixed(3);
      const w = ((c - start) * cellSize).toFixed(3);
      parts.push(`<rect x="${x}" y="${y}" width="${w}" height="${cStr}" fill="${fg}"/>`);
    }
  }
  return parts.join("");
}

/** Renders a standalone self-contained offline QR SVG (zero external assets, WCAG-labelled). */
export function renderOfflineQrSvg(
  payload: string,
  opts: { size?: number; label?: string; fg?: string; bg?: string } = {},
): string {
  const px = opts.size ?? 240;
  const matrix = encodeQrMatrix(payload);
  const safeLabel = (opts.label ?? "Offline QR Code for shhongbao.sidecoo.com")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
  const inner = renderQrModulesSvgGroup(matrix, {
    originX: 0,
    originY: 0,
    totalSize: px,
    quietModules: 4,
    fg: opts.fg ?? "#141210",
    bg: opts.bg ?? "#FFFDF8",
    cornerRadius: 12,
  });
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${px} ${px}" role="img" aria-label="${safeLabel}">${inner}</svg>`;
}
