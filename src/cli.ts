import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { PresetName, StreamParseMode } from './core/types';
import { createSanitizeStream } from './integrations/stream';

const PACKAGE_VERSION = '0.2.0';
const VALID_PRESETS = new Set<PresetName>(['gdpr', 'pci', 'hipaa', 'strict']);
const VALID_MODES = new Set<StreamParseMode>(['auto', 'json', 'text']);

function printHelp(): void {
  process.stdout.write(`log-sanitizer-pro v${PACKAGE_VERSION} — Sensitive Log Redactor CLI

Usage:
  log-sanitizer-pro <file.log> [options]
  cat app.log | log-sanitizer-pro [options]

Options:
  --preset <name>        Enable compliance preset (gdpr, pci, hipaa, strict; repeatable or comma-separated)
  --redact-path <path>   Redact dot/glob path (e.g. "users.*.ssn"; repeatable)
  --allow-path <path>    Exempt dot/glob path from redaction (repeatable)
  --allow-key <key>      Exempt object key from redaction (repeatable)
  --replacement <text>   Custom replacement text (default: "[REDACTED]")
  --no-email-mask        Disable automatic email masking
  --mode <mode>          Line parse mode: auto | json | text (default: auto)
  --format <mode>        Alias for --mode
  -o, --output <file>    Write sanitized output to file instead of stdout
  --stats                Print redaction audit stats JSON to stderr
  -h, --help             Show this help message
  -v, --version          Print version
`);
}

export interface CliConfig {
  filePath?: string;
  outputPath?: string;
  replacement?: string;
  emailMask: boolean;
  presets: PresetName[];
  redactPaths: string[];
  allowPaths: string[];
  allowKeys: string[];
  mode: StreamParseMode;
  showStats: boolean;
  help: boolean;
  version: boolean;
}

function takeNextArg(args: ReadonlyArray<string>, index: number, flag: string): string {
  const value = args[index + 1];
  if (!value) {
    throw new Error(`Missing value for ${flag}`);
  }
  return value;
}

export function parseCliArgs(args: ReadonlyArray<string>): CliConfig {
  const config: CliConfig = {
    emailMask: true,
    presets: [],
    redactPaths: [],
    allowPaths: [],
    allowKeys: [],
    mode: 'auto',
    showStats: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === '-h' || arg === '--help') {
      config.help = true;
    } else if (arg === '-v' || arg === '--version') {
      config.version = true;
    } else if (arg === '--no-email-mask') {
      config.emailMask = false;
    } else if (arg === '--stats') {
      config.showStats = true;
    } else if (arg === '--replacement') {
      config.replacement = takeNextArg(args, i, arg);
      i += 1;
    } else if (arg === '--preset') {
      const raw = takeNextArg(args, i, arg);
      i += 1;
      for (const item of raw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) {
        if (!VALID_PRESETS.has(item as PresetName)) {
          throw new Error(`Unknown preset "${item}". Expected one of: gdpr, pci, hipaa, strict`);
        }
        config.presets.push(item as PresetName);
      }
    } else if (arg === '--redact-path') {
      config.redactPaths.push(takeNextArg(args, i, arg));
      i += 1;
    } else if (arg === '--allow-path') {
      config.allowPaths.push(takeNextArg(args, i, arg));
      i += 1;
    } else if (arg === '--allow-key') {
      config.allowKeys.push(takeNextArg(args, i, arg));
      i += 1;
    } else if (arg === '--mode' || arg === '--format') {
      const raw = takeNextArg(args, i, arg).toLowerCase();
      i += 1;
      if (!VALID_MODES.has(raw as StreamParseMode)) {
        throw new Error(`Unknown mode "${raw}". Expected one of: auto, json, text`);
      }
      config.mode = raw as StreamParseMode;
    } else if (arg === '-o' || arg === '--output') {
      config.outputPath = takeNextArg(args, i, arg);
      i += 1;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      config.filePath = arg;
    }
  }

  return config;
}

export async function executeCli(argv: ReadonlyArray<string> = process.argv.slice(2)): Promise<void> {
  const config = parseCliArgs(argv);
  if (config.help) {
    printHelp();
    return;
  }
  if (config.version) {
    process.stdout.write(`${PACKAGE_VERSION}\n`);
    return;
  }

  if (!config.filePath && process.stdin.isTTY) {
    printHelp();
    return;
  }

  const sanitizerStream = createSanitizeStream({
    replacement: config.replacement,
    emailMask: config.emailMask,
    presets: config.presets.length > 0 ? config.presets : undefined,
    redactPaths: config.redactPaths.length > 0 ? config.redactPaths : undefined,
    allowPaths: config.allowPaths.length > 0 ? config.allowPaths : undefined,
    allowKeys: config.allowKeys.length > 0 ? config.allowKeys : undefined,
    mode: config.mode,
  });

  const isSameFile =
    Boolean(config.filePath && config.outputPath) &&
    path.resolve(config.filePath!) === path.resolve(config.outputPath!);

  if (isSameFile && config.filePath) {
    // Buffer in memory first so writing back to the same file never truncates unread input.
    const raw = fs.readFileSync(config.filePath, 'utf8');
    const source = Readable.from([raw]);
    const chunks: string[] = [];
    sanitizerStream.on('data', (chunk: string | Buffer) => {
      chunks.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
    });
    await pipeline(source, sanitizerStream);
    fs.writeFileSync(config.outputPath!, chunks.join(''), 'utf8');
  } else {
    const inputStream: NodeJS.ReadableStream = config.filePath
      ? fs.createReadStream(config.filePath, { encoding: 'utf8' })
      : process.stdin;

    if (config.outputPath) {
      const outputStream = fs.createWriteStream(config.outputPath, { encoding: 'utf8' });
      await pipeline(inputStream, sanitizerStream, outputStream);
    } else {
      sanitizerStream.on('data', (chunk: string | Buffer) => {
        process.stdout.write(chunk);
      });
      await pipeline(inputStream, sanitizerStream);
    }
  }

  if (config.showStats) {
    process.stderr.write(`${JSON.stringify(sanitizerStream.getStats())}\n`);
  }
}

if (!process.env['VITEST']) {
  executeCli().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`log-sanitizer-pro error: ${message}\n`);
    process.exitCode = 1;
  });
}
