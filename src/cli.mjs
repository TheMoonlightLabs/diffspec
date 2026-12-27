#!/usr/bin/env node
import fs from 'node:fs';
import { analyzeDiff, DiffSpecError } from './analyzer.mjs';

function printHelp() {
  console.log(`diffspec — Parse git diffs into behavioral contracts & risk hotspots

Usage:
  diffspec <diff-file> [--json] [--fail-above <score>]
  git diff | diffspec [--json] [--fail-above <score>]

Options:
  --json               Output machine-readable JSON
  --fail-above <n>     Exit with code 2 if risk_score > n
  -h, --help           Show this help message`);
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes('-h') || args.includes('--help')) {
    printHelp();
    process.exit(0);
  }

  const jsonMode = args.includes('--json');
  let failAbove = null;
  const failIdx = args.indexOf('--fail-above');
  if (failIdx !== -1 && args[failIdx + 1]) {
    failAbove = Number(args[failIdx + 1]);
  }

  const fileArg = args.find((a, i) => !a.startsWith('-') && (failIdx === -1 || i !== failIdx + 1));

  let diffText = '';
  if (fileArg) {
    diffText = fs.readFileSync(fileArg, 'utf8');
  } else if (!process.stdin.isTTY) {
    diffText = await readStdin();
  } else {
    printHelp();
    process.exit(1);
  }

  try {
    const result = analyzeDiff(diffText);
    if (jsonMode) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`DiffSpec Risk: ${result.risk_score}/100 (${result.risk_level.toUpperCase()})`);
      console.log(
        `Files: ${result.stats.files_changed} | +${result.stats.insertions} -${result.stats.deletions} | Hunks: ${result.stats.hunks}`
      );
      if (result.hotspots.length) {
        console.log('\nHotspots:');
        for (const h of result.hotspots) {
          console.log(`  [${h.severity.toUpperCase()}] ${h.file}:${h.line} (${h.category}) — ${h.reason}`);
        }
      }
      if (result.contracts.length) {
        console.log('\nContracts:');
        for (const c of result.contracts) {
          console.log(`  [${c.change_type}] ${c.file}: ${c.summary}`);
        }
      }
    }

    if (failAbove !== null && !Number.isNaN(failAbove) && result.risk_score > failAbove) {
      process.exit(2);
    }
  } catch (err) {
    if (err instanceof DiffSpecError) {
      console.error(`DiffSpec Error (${err.code}): ${err.message}`);
      process.exit(1);
    }
    throw err;
  }
}

main();
