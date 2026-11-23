import { createHmac, timingSafeEqual } from "node:crypto";
import { appendFile, mkdir } from "node:fs/promises";
import express from "express";

const port = Number(process.env.PORT || 3080);
const secret = process.env.WEBHOOK_SECRET || "";
const maxSkewSeconds = Number(process.env.MAX_SKEW_SECONDS || 300);
const logPath = "/data/events.ndjson";

if (!secret || secret.length < 16) {
  console.error("WEBHOOK_SECRET must be set (min 16 chars)");
  process.exit(1);
}

await mkdir("/data", { recursive: true });

const app = express();
// Sirov body je obavezan — potpis ide nad tačnim bajtovima.
app.use(
  express.raw({
    type: ["application/json", "application/*+json", "text/plain"],
    limit: "2mb",
  }),
);

function verify(rawBody, timestamp, signature) {
  if (!timestamp || !signature?.startsWith("sha256=")) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return false;
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > maxSkewSeconds) return false;

  const expected =
    "sha256=" +
    createHmac("sha256", secret).update(`${ts}.${rawBody}`).digest("hex");

  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

app.get("/health", (_req, res) => {
  res.status(200).json({ ok: true });
});

app.post("/hooks/helpdesk-audit", async (req, res) => {
  const rawBody = Buffer.isBuffer(req.body) ? req.body.toString("utf8") : "";
  const timestamp = req.get("x-helpdesk-timestamp");
  const signature = req.get("x-helpdesk-signature");

  if (!verify(rawBody, timestamp, signature)) {
    return res.status(401).json({ error: "invalid_signature" });
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return res.status(400).json({ error: "invalid_json" });
  }

  const line = JSON.stringify({
    receivedAt: new Date().toISOString(),
    schemaVersion: parsed.schemaVersion,
    sentAt: parsed.sentAt,
    eventCount: Array.isArray(parsed.events) ? parsed.events.length : 0,
    events: parsed.events,
  });

  console.log(`accepted events=${parsed.events?.length ?? 0}`);
  await appendFile(logPath, line + "\n", "utf8");
  // HelpDesk traži samo 2xx u roku od 5s
  return res.status(204).end();
});

app.listen(port, () => {
  console.log(`audit-webhook-receiver on :${port}`);
});
