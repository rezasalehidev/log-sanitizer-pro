import fs from 'node:fs';
import { LogSanitizer } from './core/sanitizer';

const PACKAGE_VERSION = '0.1.0';

function printHelp(): void {
  process.stdout.write(`log-sanitizer-pro v${PACKAGE_VERSION} — Sensitive Log Redactor CLI

Usage:
  log-sanitizer-pro <file.log> [--replacement <text>] [--no-email-mask]
  cat app.log | log-sanitizer-pro
      Reads JSON / NDJSON lines or plain text logs and outputs sanitized logs to stdout.
`);
}

function sanitizeLine(line: string, sanitizer: LogSanitizer): string {
  const trimmed = line.trim();
  if (!trimmed) return line;
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      return JSON.stringify(sanitizer.sanitize(parsed));
    } catch {
      return sanitizer.sanitizeString(line);
    }
  }
  return sanitizer.sanitizeString(line);
}

async function readStreamText(stream: NodeJS.ReadableStream): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function runCli(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes('-h') || args.includes('--help')) {
    printHelp();
    return;
  }
  if (args.includes('-v') || args.includes('--version')) {
    process.stdout.write(`${PACKAGE_VERSION}\n`);
    return;
  }

  let filePath: string | undefined;
  let replacement: string | undefined;
  let emailMask = true;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === '--no-email-mask') {
      emailMask = false;
    } else if (arg === '--replacement' && args[i + 1]) {
      replacement = args[i + 1]!;
      i += 1;
    } else if (!arg.startsWith('-')) {
      filePath = arg;
    }
  }

  const sanitizer = new LogSanitizer({ replacement, emailMask });
  const rawText = filePath
    ? fs.readFileSync(filePath, 'utf8')
    : !process.stdin.isTTY
      ? await readStreamText(process.stdin)
      : '';

  if (!rawText && !filePath) {
    printHelp();
    return;
  }

  const lines = rawText.split(/\r?\n/);
  const output = lines.map((line) => sanitizeLine(line, sanitizer)).join('\n');
  process.stdout.write(output.endsWith('\n') ? output : `${output}\n`);
}

runCli().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`log-sanitizer-pro error: ${message}\n`);
  process.exitCode = 1;
});
