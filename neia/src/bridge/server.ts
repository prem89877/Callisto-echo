/**
 * Bridge process started by Python. stdout carries only protocol lines; no port is opened.
 */
import { serve } from "./serve.ts";

const server = serve({
  input: process.stdin,
  output: process.stdout,
  env: process.env,
  onClose: () => process.exit(0),
});
process.on("SIGTERM", () => void server.shutdown());
