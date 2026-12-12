/**
 * server.js — EFM Identity Portal dev/prod server
 *
 * Features:
 *   • Serves static SPA files
 *   • POST /api/log — receives structured logs from browser
 *   • Prints color-coded, structured JSON logs to npm console
 *   • Decodes and displays JWT claims safely (no raw tokens)
 *   • Industry-standard log format: timestamp | level | event | data
 */

"use strict";

const express  = require("express");
const path     = require("path");

const app  = express();
const PORT = process.env.PORT || 3085;
const ENV  = process.env.NODE_ENV || "development";

/* ══════════════════════════════════════════════════════════
   ANSI COLOR CODES — terminal color output
══════════════════════════════════════════════════════════ */
const C = {
  reset:  "\x1b[0m",
  bold:   "\x1b[1m",
  dim:    "\x1b[2m",
  // Foreground
  black:  "\x1b[30m",
  red:    "\x1b[31m",
  green:  "\x1b[32m",
  yellow: "\x1b[33m",
  blue:   "\x1b[34m",
  cyan:   "\x1b[36m",
  white:  "\x1b[37m",
  gray:   "\x1b[90m",
  // Backgrounds
  bgRed:    "\x1b[41m",
  bgYellow: "\x1b[43m",
  bgBlue:   "\x1b[44m",
  bgCyan:   "\x1b[46m",
};

/* ══════════════════════════════════════════════════════════
   SERVER-SIDE LOGGER
══════════════════════════════════════════════════════════ */
const ServerLogger = {

  /* Level → color + label */
  _levelStyle: {
    DEBUG: { color: C.gray,                label: " DBG " },
    INFO:  { color: C.cyan + C.bold,       label: " INF " },
    WARN:  { color: C.yellow + C.bold,     label: " WRN " },
    ERROR: { color: C.red + C.bold,        label: " ERR " },
    HTTP:  { color: C.blue,                label: " HTTP" },
    TOKEN: { color: C.green + C.bold,      label: " TKN " },
  },

  /* Format timestamp */
  _ts() {
    return new Date().toISOString();
  },

  /* Print a separator line */
  _separator(char = "─", len = 72, color = C.gray) {
    console.log(`${color}${char.repeat(len)}${C.reset}`);
  },

  /* Core print function */
  _print(level, event, data = {}) {
    const style = this._levelStyle[level] || this._levelStyle.INFO;
    const ts    = this._ts();

    // ── Header line ────────────────────────────────────────
    console.log(
      `${C.gray}${ts}${C.reset} ` +
      `${style.color}[${style.label}]${C.reset} ` +
      `${C.white}${C.bold}${event}${C.reset}` +
      (data.correlationId ? ` ${C.gray}corr=${data.correlationId.substring(0,8)}…${C.reset}` : "")
    );

    // ── Data fields (exclude meta-fields already in header) ─
    const skip = new Set(["timestamp","level","service","env","event","url","userAgent","correlationId"]);
    const fields = Object.entries(data).filter(([k]) => !skip.has(k));

    fields.forEach(([key, val]) => {
      if (val === undefined || val === null) return;
      const formatted = (typeof val === "object")
        ? JSON.stringify(val, null, 2).split("\n").map((l, i) =>
            i === 0 ? l : `           ${l}`).join("\n")
        : String(val);
      console.log(`  ${C.gray}${key.padEnd(16)}${C.reset} ${formatted}`);
    });
  },

  /* ── Public methods ─────────────────────────────────── */
  debug: (event, data) => ServerLogger._print("DEBUG", event, data),
  info:  (event, data) => ServerLogger._print("INFO",  event, data),
  warn:  (event, data) => ServerLogger._print("WARN",  event, data),
  error: (event, data) => ServerLogger._print("ERROR", event, data),

  /* Special: pretty-print token event with claim table */
  token(event, data) {
    const style = this._levelStyle.TOKEN;
    const ts    = this._ts();

    this._separator("═");
    console.log(
      `${C.gray}${ts}${C.reset} ` +
      `${style.color}[TOKEN]${C.reset} ` +
      `${C.green}${C.bold}${event}${C.reset}`
    );
    this._separator("─");

    /* Account summary */
    if (data.account) {
      console.log(`  ${C.cyan}Account   ${C.reset} ${data.account}`);
    }
    if (data.policy) {
      console.log(`  ${C.cyan}Policy    ${C.reset} ${data.policy}`);
    }
    if (data.tokenType) {
      console.log(`  ${C.cyan}TokenType ${C.reset} ${data.tokenType}`);
    }
    if (data.scopes) {
      console.log(`  ${C.cyan}Scopes    ${C.reset} ${data.scopes.join(" ")}`);
    }
    if (data.expiresOn) {
      console.log(`  ${C.cyan}ExpiresOn ${C.reset} ${data.expiresOn}`);
    }
    if (data.fromCache !== undefined) {
      console.log(`  ${C.cyan}FromCache ${C.reset} ${data.fromCache}`);
    }
    if (data.accessToken) {
      console.log(`  ${C.yellow}AccToken  ${C.reset} ${data.accessToken}  ${C.gray}(masked)${C.reset}`);
    }
    if (data.idToken) {
      console.log(`  ${C.yellow}IdToken   ${C.reset} ${data.idToken}  ${C.gray}(masked)${C.reset}`);
    }

    /* Claims table */
    if (data.idTokenClaims && Object.keys(data.idTokenClaims).length > 0) {
      this._separator("─");
      console.log(`  ${C.bold}ID Token Claims${C.reset}`);
      this._separator("·", 40);

      const CLAIM_ORDER = ["sub","oid","name","given_name","family_name",
                           "email","tfp","acr","iss","aud","ver","exp","iat","nbf"];
      const claims = data.idTokenClaims;

      CLAIM_ORDER.forEach(key => {
        if (claims[key] === undefined) return;
        let val = claims[key];
        // Format epoch timestamps
        if ((key === "exp" || key === "iat" || key === "nbf") && typeof val === "number") {
          val = `${val}  ${C.gray}(${new Date(val * 1000).toISOString()})${C.reset}`;
        }
        // Highlight policy claim
        const valColor = ["tfp","acr"].includes(key) ? C.green : C.white;
        console.log(`    ${C.gray}${key.padEnd(14)}${C.reset} ${valColor}${val}${C.reset}`);
      });
    }

    this._separator("═");
  },

  /* HTTP request logger */
  http(req, res, duration) {
    const statusColor = res.statusCode >= 400 ? C.red
                      : res.statusCode >= 300 ? C.yellow
                      : C.green;
    console.log(
      `${C.gray}${this._ts()}${C.reset} ` +
      `${C.blue}[ HTTP]${C.reset} ` +
      `${C.bold}${req.method.padEnd(6)}${C.reset} ` +
      `${req.path.padEnd(30)} ` +
      `${statusColor}${res.statusCode}${C.reset} ` +
      `${C.gray}${duration}ms${C.reset}`
    );
  },
};

/* ══════════════════════════════════════════════════════════
   MIDDLEWARE
══════════════════════════════════════════════════════════ */
app.use(express.json({ limit: "32kb" }));

/* Request timing middleware */
app.use((req, res, next) => {
  req._startTime = Date.now();
  res.on("finish", () => {
    // Skip logging the log endpoint itself to avoid recursion noise
    if (req.path !== "/api/log") {
      ServerLogger.http(req, res, Date.now() - req._startTime);
    }
  });
  next();
});

/* ══════════════════════════════════════════════════════════
   LOG ENDPOINT — receives structured logs from browser
══════════════════════════════════════════════════════════ */
app.post("/api/log", (req, res) => {
  res.status(204).end();   // respond immediately, process async

  const entry = req.body;
  if (!entry || !entry.event) return;

  const level = (entry.level || "INFO").toUpperCase();
  const event = entry.event;

  /* Route MSAL auth success to special token printer */
  if (event === "MSAL_AUTH_SUCCESS") {
    ServerLogger.token(event, {
      account:       entry.account,
      policy:        entry.policy,
      tokenType:     entry.tokenType,
      scopes:        entry.scopes,
      expiresOn:     entry.expiresOn,
      fromCache:     entry.fromCache,
      accessToken:   entry.accessToken,
      idToken:       entry.idToken,
      idTokenClaims: entry.idTokenClaims,
    });
    return;
  }

  /* Route SESSION_RESTORED to info with highlights */
  if (event === "SESSION_RESTORED") {
    ServerLogger._separator("─", 60);
    ServerLogger.info(event, {
      correlationId: entry.correlationId,
      username:      entry.username,
      oid:           entry.oid,
      policy:        entry.policy,
      exp:           entry.exp,
    });
    return;
  }

  /* Generic level routing */
  const logFn = {
    DEBUG: ServerLogger.debug,
    INFO:  ServerLogger.info,
    WARN:  ServerLogger.warn,
    ERROR: ServerLogger.error,
  }[level] || ServerLogger.info;

  logFn.call(ServerLogger, event, {
    correlationId: entry.correlationId,
    ...Object.fromEntries(
      Object.entries(entry).filter(([k]) =>
        !["timestamp","level","service","env","event","url","userAgent","correlationId"].includes(k)
      )
    ),
  });
});

/* ══════════════════════════════════════════════════════════
   STATIC FILES + SPA FALLBACK
══════════════════════════════════════════════════════════ */
/* Serve only what the browser needs.  (Was express.static(__dirname), which also
   exposed server.js, package.json and anything else in the folder.) */
app.use("/css", express.static(path.join(__dirname, "css")));
app.use("/js",  express.static(path.join(__dirname, "js")));

/* SPA fallback — all non-API, non-asset routes → index.html */
app.get(/^(?!\/api\/).*$/, (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

/* ══════════════════════════════════════════════════════════
   STARTUP
══════════════════════════════════════════════════════════ */
app.listen(PORT, () => {
  console.clear();
  ServerLogger._separator("═");
  console.log(
    `${C.cyan}${C.bold}  EFM Identity Portal${C.reset}` +
    `${C.gray}  //  Express Dev Server${C.reset}`
  );
  ServerLogger._separator("─");
  console.log(`  ${C.gray}env     ${C.reset} ${ENV}`);
  console.log(`  ${C.gray}port    ${C.reset} ${PORT}`);
  console.log(`  ${C.gray}url     ${C.reset} ${C.cyan}http://localhost:${PORT}${C.reset}`);
  console.log(`  ${C.gray}log api ${C.reset} POST /api/log`);
  console.log(`  ${C.gray}pid     ${C.reset} ${process.pid}`);
  ServerLogger._separator("═");
  console.log();
});
