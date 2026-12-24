/**
 * Aquiles task console (CLI).
 *
 * A minimal operator front-end that sends requests to the API client, which
 * routes them to the HTTP API. Run with a TypeScript runtime, e.g.:
 *
 *   deno run --allow-net web/function/console.ts stats
 *   deno run --allow-net web/function/console.ts engagement configs/engagement.example.json
 *   deno run --allow-net web/function/console.ts start "recon" app.dmz.acme.example:443
 *   deno run --allow-net web/function/console.ts task task-1699999999-1
 *   deno run --allow-net web/function/console.ts findings high
 */

import { AquilesClient, AquilesApiError, type Severity } from "../api.ts";

const BASE = globalThis.Deno?.env.get("AQUILES_URL") ?? "http://localhost:8787";
const client = new AquilesClient(BASE);

type Argv = string[];
const argv: Argv = globalThis.Deno?.args ?? process.argv.slice(2);

async function main(args: Argv): Promise<void> {
  const [cmd, ...rest] = args;
  switch (cmd) {
    case "health":
      print(await client.health());
      break;
    case "engagement": {
      const path = rest[0];
      if (!path) throw new Error("usage: engagement <path-to-json>");
      const raw = await readFile(path);
      print(await client.loadEngagement(JSON.parse(raw)));
      break;
    }
    case "scope":
      print(await client.getEngagement());
      break;
    case "start": {
      const [objective, target] = rest;
      if (!objective || !target) throw new Error("usage: start <objective> <target>");
      print(await client.startTask(objective, target));
      break;
    }
    case "tasks":
      print(await client.listTasks());
      break;
    case "task": {
      if (!rest[0]) throw new Error("usage: task <id>");
      print(await client.getTask(rest[0]));
      break;
    }
    case "cancel": {
      if (!rest[0]) throw new Error("usage: cancel <id>");
      print(await client.cancelTask(rest[0]));
      break;
    }
    case "campaign": {
      const [name, objective, ...targets] = rest;
      if (!name || !objective || targets.length === 0) {
        throw new Error("usage: campaign <name> <objective> <target...>");
      }
      print(await client.launchCampaign(name, objective, targets));
      break;
    }
    case "findings":
      print(await client.findings((rest[0] as Severity) ?? "info"));
      break;
    case "assets":
      print(await client.assets());
      break;
    case "stats":
      print(await client.stats());
      break;
    default:
      console.log(usage());
  }
}

function usage(): string {
  return [
    "Aquiles console — authorized security testing",
    "",
    "commands:",
    "  health                         check the API is up",
    "  engagement <path.json>         load an engagement scope",
    "  scope                          show the active engagement",
    "  start <objective> <target>     start a task against an in-scope target",
    "  tasks                          list tasks",
    "  task <id>                      show one task and its audit trail",
    "  cancel <id>                    cancel a running task",
    "  campaign <name> <obj> <t...>   launch a task per target",
    "  findings [severity]            list findings (info|low|medium|high|critical)",
    "  assets                         list discovered assets",
    "  stats                          show engagement counters",
  ].join("\n");
}

function print(v: unknown): void {
  console.log(JSON.stringify(v, null, 2));
}

async function readFile(path: string): Promise<string> {
  if (globalThis.Deno) return await globalThis.Deno.readTextFile(path);
  const fs = await import("node:fs/promises");
  return await fs.readFile(path, "utf8");
}

main(argv).catch((err) => {
  if (err instanceof AquilesApiError) {
    console.error(`API error ${err.status}: ${err.message}`);
  } else {
    console.error(`error: ${(err as Error).message}`);
  }
  (globalThis.Deno?.exit ?? process.exit)(1);
});

// Minimal ambient declarations so this file type-checks without @types.
declare const globalThis: {
  Deno?: {
    args: string[];
    env: { get(k: string): string | undefined };
    readTextFile(p: string): Promise<string>;
    exit(code: number): never;
  };
  process?: unknown;
};
declare const process: { argv: string[]; exit(code: number): never };
