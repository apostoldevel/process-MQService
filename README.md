[![ru](https://img.shields.io/badge/lang-ru-green.svg)](README.ru-RU.md)

MQService — message exchange
-

**Process** for **Apostol CRM**[^crm].

Description
-

**MQService** is a background process-module for the [A-POST-OL (C++20)](https://github.com/apostoldevel/libapostol) framework. It carries a durable, store-and-forward message exchange between nodes — built for a star of a shore data-centre and one or many vessels connected over an unreliable, metered, weeks-apart link.

It is the replacement for the withdrawn `Replication` process. The row-by-row path was rejected: it applied inbound rows with raw DML after disabling triggers, bypassing the entity layer and its hash chain. MQService applies inbound only through each message class's `ingest` — which checks the signature, the origin and the place in the chain, and parks what fails in dead-letter instead of writing it anyway.

The model, in one line: a **Kafka-style durable log** (read does not consume; the reader keeps the offset), **RabbitMQ-style routing** (a class of event binds to a channel; priority lives on the channel), and **MQTT-style per-class delivery** (priority · delivery guarantee · time-to-live are three independent axes, not one system-wide setting) — carried over a **short catch-up session**, not a live socket. The full rationale lives in the consuming project's design note.

### Enabling wire exchange

Leave `module.MQService.enable` false to disable registration. A legacy profile without
`role` keeps the command listener when the host explicitly creates the process. It adds
no exchange thread, HTTP route, wire call or extra connection.

Build with `WITH_POSTGRESQL`, `WITH_SSL` and `WITH_CURL`. Before checking the role, install
the application's RFC 8785 canonicalizer once with
`apostol::set_mq_canonicalizer(std::string (*)(const nlohmann::json&))`.
Use `apostol::mq_role(app)` at registration. An enabled wire profile fails at startup
if required features, configuration, credentials or the canonicalizer are missing.

* **hub** — call `apostol::register_mq_worker(app)` in each worker before catch-all
  modules. The TLS terminator must preserve compressed bodies and headers. The worker
  handles POST on `/mq/v1/sessions`, `/mq/v1/sessions/{id}/lanes/{channel}` and
  `/mq/v1/sessions/{id}/close`. Configure each trusted HS256 client under the default
  OAuth provider with a unique client ID, a secret and explicit issuers. The database
  verifies the active grant and the peer binding on each request.
* **edge** — register the process only for this role. It obtains a client-credentials
  token and submits one persisted request per job. A retry keeps its UUID, path and
  gzip body. The access token stays in memory. A pause holds subsequent jobs.
  A session covers all negotiated channels on the selected link.

Both profiles require `node`, `node_cert_file`, `node_key_file` and `node_ca_file`.
Supply a non-CA X.509 certificate with explicit `digitalSignature` key usage, trusted
by the CA in `node_ca_file`. Use PEM for both certificates and unencrypted PKCS#8
PEM for the matching Ed25519 private key. Edge also requires `peer`, `url` (HTTPS base URL), `token_url` (HTTPS),
`ca_file` (TLS), `client_id` and `client_secret_file`. Use `link` to select a link
explicitly. Otherwise the first channel in lexical order selects it. Relative file
names resolve under the installed prefix. Keep credentials in protected files.

Each enabled worker or edge process uses one background thread with its own libpq
connection. The address comes from the helper settings and the login from
`postgres.exchange.user` and `postgres.exchange.password`. Hub replies are deferred
until commit. A busy worker rejects additional calls with HTTP 503. Storage errors
outside the protocol's refusal list return HTTP 500 without database diagnostics.
A stored reply is verified again before it is replayed. If any of its messages can no
longer be verified, including a signing certificate that is no longer available, the
hub returns HTTP 500 and the edge keeps the call until its session expires. A refused
binding returns HTTP 403.

### Database contract

The configuration supplies the following functions in schema `api`. The prefixes
`mq_wire_` and `mq_idempotency_` belong to the configuration. The platform owns the
remaining `mq_` functions.

| Purpose | Functions |
|---|---|
| Identity | `mq_wire_peer`, `mq_wire_remote`, `mq_wire_cert` |
| State | `mq_wire_lock`, `mq_wire_restore`, `mq_wire_open`, `mq_wire_attach`, `mq_wire_lane`, `mq_wire_close` |
| Edge calls | `mq_wire_call`, `mq_wire_drop`, `mq_wire_mark` |
| Delivery | `mq_wire_queue`, `mq_wire_seal`, `mq_wire_message`, `mq_wire_accept`, `mq_wire_pending`, `mq_wire_outcome`, `mq_wire_ack`, `mq_wire_finish` |
| Replay | `mq_idempotency_get`, `mq_idempotency_put` |

Each transaction runs at READ COMMITTED. Serialize by peer, recheck the binding after
the lock and return only live cache entries. Keep outcomes across sessions. Advance
the sender only through contiguous saved outcomes and the receiver's watermark.
Use channels without expiry or compaction. Grant execution of the wire functions
only to the configured exchange login.

Main characteristics:

* Written in C++20 on the asynchronous, non-blocking **epoll** model.
* Connects to **PostgreSQL** through `libpq` under a **database role of its own** (`postgres.exchange`), on a pool it opens itself — not the process's helper pool. The database can then admit inbound exchange under that role alone.
* Authenticates via OAuth2 `client_credentials` with `BotSession`.
* Takes runtime commands over a PostgreSQL `LISTEN "mq_cmd"` channel — **applied without a restart**: on a vessel a process restart is an event, and changing an interval or pausing a channel must not be one.

### Architecture

MQService follows the **ProcessModule** pattern:

```
Application
  └── ModuleProcess (generic process shell: signals, EventLoop, PgPool)
        └── MQService (ProcessModule: business logic only)
```

The process lifecycle (signal handling, crash recovery, the heartbeat timer) is owned by the generic `ModuleProcess` shell. The framework beats and stops only the pools it opened, so `MQService` does that for its own pool: a pool timer every 60 s, `on_stopping` cancels it, mutes the pool's notifications and starts the stop round, which fails a query with no connection — the framework's own round: a quarter of the stop budget or of `process.stop_timeout`, whichever is shorter, and at most 1.5 s — `busy` waits for the work in flight, `on_stop` detaches the pool and destroys it while the loop lives. The service session is not closed at stop — it outlives the process by design and is handed back on the next start.

### Edge scheduling

```
heartbeat (1 s)
  └── BotSession::refresh_if_needed()        (own pool: its own 60 s timer)
  └── once authenticated → status: running
  └── process_command_queue()          ← drains commands from LISTEN "mq_cmd"
  └── mode == paused   → hold, nothing runs
      mode == manual   → run_session() only on an explicit "sync now"
      mode == automatic→ run_session() on the interval, or on "sync now"
        └── run_session()  → submit the next durable edge call
```

### Run mode — changed on the fly, never by a restart

| Mode | Session runs |
|------|--------------|
| `automatic` | on the configured interval, and on an explicit request |
| `manual` | only on an explicit "sync now" |
| `paused` | never; the channel is held until resumed |

### Commands on `LISTEN "mq_cmd"`

The `NOTIFY mq_cmd, '<payload>'` payload is either a JSON object or a bare shorthand word:

```
{"cmd":"mode","mode":"automatic|paused|manual"}   switch run mode
{"cmd":"sync"[,"channel":"<code>"]}               request an immediate session
"pause" | "resume" | "automatic" | "manual"       shorthand for a mode switch
"sync"                                            shorthand for a sync request
```

A malformed payload is logged and ignored; the process keeps running.

Configuration
-

In the application profile's `module` block:

```json
{
  "module": {
    "MQService": {
      "enable": false,
      "heartbeat": 60000,
      "mode": "automatic"
    }
  },
  "postgres": {
    "exchange": {
      "user": "exchange",
      "password": "${PGPASSWORD_EXCHANGE}"
    }
  }
}
```

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `enable` | bool | `false` | Enable/disable the process. |
| `heartbeat` | int | `60000` | Session tick, in milliseconds. Administrator-tunable; the real per-band defaults live on `mq.channel`. |
| `mode` | string | `automatic` | Startup run mode: `automatic`, `paused` or `manual`. Overridden at runtime by `mq_cmd`. |
| `max_pending` | int | `256` | Cap on the `mq_cmd` command queue. A full queue drops the command with a warning rather than swallowing it — the queue carries control, so a lost command is logged. |

`postgres.exchange` — required when the process is enabled:

| Parameter | Type | Description |
|-----------|------|-------------|
| `user` | string | The database role MQService connects as. A role of its own: the role of the worker, helper or kernel pool is refused. |
| `password` | string | Its password, usually `${VAR}` expanded from the environment. |

Only these two keys (and `_comment`) are read. Every other connection parameter — host, port, database, TLS, `application_name` and the rest — is the helper pool's resolved connection — directly to the server, which `LISTEN` needs (a transaction pooler drops it). `PGUSER` / `PGPASSWORD` from the environment are **not** applied to this pool: they apply to every framework pool without a variable of its own and would silently replace the role.

The process **refuses to start**, naming the key, on: no `postgres.helper` connection, an absent section or one that is not an object, a key other than `user` / `password`, an empty value (an unset `${VAR}` expands to an empty string), a blank, a control or a non-ASCII character in `user`, a control character in `password`, a `user` equal to the role of another pool of the process (a pool that names no user is compared by libpq's default user). The master then respawns it with a backoff — the failure repeats in the log until the configuration is fixed.

The role must be able to do what the process does on the database: sign in through `BotSession` (`api.login`, `api.get_sessions`, `api.authorize`), `LISTEN`, and the exchange calls. With db-platform the simplest grant is membership in the helper pool's role. Checks in the database that name the connection's role decide by that name, not by membership — what the database admits under the role is the database's configuration.

**Logging.** The own pool writes to stderr at `log.level` — what the framework's pools do when `log.postgres` is not set. It does not write to `log.postgres` when that is set: the framework's file logger is not reachable from a module.

Also required:

* the `postgres.helper` connection (its address is the one the own pool uses);
* OAuth2 `service` credentials in `conf/oauth2/default.json`.

Installation
-

Follow the build and installation guidance for [A-POST-OL (C++20)](https://github.com/apostoldevel/libapostol#build-and-installation).

[^crm]: **Apostol CRM** — a template project built on the [A-POST-OL](https://github.com/apostoldevel/libapostol) (C++20) and [PostgreSQL Framework for Backend Development](https://github.com/apostoldevel/db-platform) frameworks.
