//! `nostrfy.toml` configuration: relay identity, server binding,
//! limits, database, daemon paths and NIP toggles.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, config_err};

pub const DEFAULT_CONFIG: &str = "nostrfy.toml";

/// NIPs advertised in the NIP-11 document. NIPs whose behaviour is purely
/// client-side are generally not advertised (NIP-11: "Client-side NIPs SHOULD
/// NOT be advertised"): NIP-28 explicitly "imposes no additional requirements
/// on relays", so it is not listed. The client-side NIPs that ARE listed
/// (17/22/32/46/47/57/59/65/78/84/85/87/88/94) are advertised deliberately:
/// the relay stores and serves their events (or forwards their ephemeral
/// kinds), so clients rely on them. NIP-34 (git) is advertised only when
/// `relay.enabled_git` is set (the kinds are rejected otherwise). NIP-A3
/// (kind 10133) is served but cannot be advertised: it is a `draft` with no
/// integer identifier and NIP-11's `supported_nips` is an array of integer
/// identifiers. File storage is covered too: NIP-94 (file metadata) is
/// stored and served like any other event, and Blossom (BUD-01/02, NIP-B7)
/// is served by the dedicated `[blossom]` file server; NIP-95 (plain HTTP
/// file storage) and NIP-96 (HTTP file storage integration) are not
/// implemented. NIP-33 was merged into NIP-01 but remains
/// advertised for clients that check it.
pub const RELAY_NIPS: &[u16] = &[
    1, 9, 11, 13, 17, 22, 26, 29, 32, 33, 34, 40, 42, 43, 45, 46, 47, 50, 57, 59, 62, 65, 66, 67,
    70, 77, 78, 84, 85, 86, 87, 88, 91, 94, 98,
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub relay: RelayConfig,
    pub server: ServerConfig,
    pub rpc: RpcConfig,
    pub limits: LimitsConfig,
    pub database: DatabaseConfig,
    pub daemon: DaemonConfig,
    /// Initial access control lists (NIP-86 bans/allowlists), seeded at
    /// startup so they survive restarts.
    pub access: AccessControl,
    /// Blossom file server (media hosting) settings.
    pub blossom: BlossomConfig,
}

/// Blossom (BUD-01/02) file server configuration.
///
/// The feature is active when `host` is non-empty: requests whose Host
/// header matches it are served only the Blossom routes (like
/// `server.api_host` for the REST API), so the media server and the relay
/// live on the same port behind one reverse proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BlossomConfig {
    /// Hostname dedicated to the Blossom server (e.g. `media.example.com`).
    /// Empty = the feature is disabled.
    pub host: String,
    /// Storage backend: `"local"` (files under `local_path`) or `"s3"`
    /// (any S3-compatible service, including Cloudflare R2).
    pub storage: String,
    /// Directory for local storage. Files are kept as
    /// `<local_path>/<npub1...>/<sha256>` (the `bucket/{npub1}/{file}`
    /// hierarchy on disk).
    pub local_path: PathBuf,
    /// Maximum accepted upload size in bytes (the HTTP body limit for
    /// `PUT /upload`).
    pub max_upload_bytes: usize,
    /// Local-storage disk-full guard: uploads are refused while the free
    /// space on the filesystem hosting `local_path` is below this many
    /// bytes (a full disk would make the LMDB writer fail). 0 disables
    /// the check.
    pub min_free_bytes: u64,
    /// S3 endpoint (e.g. `https://<account>.r2.cloudflarestorage.com` for
    /// Cloudflare R2, `https://s3.amazonaws.com` for AWS).
    pub s3_endpoint: String,
    /// S3 region (Cloudflare R2 uses `"auto"`).
    pub s3_region: String,
    /// S3 bucket name — the `bucket` of the `bucket/{npub1}/{file}` layout.
    pub s3_bucket: String,
    pub s3_access_key: String,
    pub s3_secret_key: String,
    /// When true, only the pubkeys in the Blossom upload allowlist may
    /// upload blobs. The allowlist itself lives in the relay database
    /// (LMDB), managed with `nostrfy blossom allow/deny`.
    pub restrict_uploads: bool,
    /// Compress eligible Blossom responses on the fly with Brotli when the
    /// client advertises `Accept-Encoding: br`. Images and text/JSON are
    /// eligible; ranges and HEAD are never compressed. On-the-fly Brotli
    /// spends CPU per request (quality 4); disable it on a relay whose
    /// media is mostly already-compressed JPEG/WebP if CPU matters more
    /// than a small transfer saving.
    pub brotli: bool,
    /// Upper bound on a blob compressed with Brotli (bytes). Larger blobs
    /// are served identity to bound the per-request CPU cost. The lower
    /// bound is a fixed 1 KiB.
    pub brotli_max_bytes: usize,
}

impl Default for BlossomConfig {
    fn default() -> Self {
        BlossomConfig {
            host: String::new(),
            storage: "local".into(),
            local_path: PathBuf::from("./data/images"),
            max_upload_bytes: 20 * 1024 * 1024,
            min_free_bytes: 32 * 1024 * 1024,
            s3_endpoint: String::new(),
            s3_region: String::new(),
            s3_bucket: String::new(),
            s3_access_key: String::new(),
            s3_secret_key: String::new(),
            restrict_uploads: false,
            brotli: true,
            brotli_max_bytes: 8 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RelayConfig {
    pub name: String,
    pub description: String,
    pub pubkey: String,
    pub contact: String,
    pub icon: String,
    pub post_policy: String,
    /// Hex-encoded secret key of the relay itself. When set, the relay can
    /// sign and publish NIP-29 group metadata events.
    pub private_key: String,
    /// Public URL of this relay (e.g. "wss://relay.example.com"). Used for
    /// NIP-62 request-to-vanish matching; falls back to host:port when empty.
    pub public_url: String,
    /// Optional LiveKit server URL for NIP-29 live audio/video rooms.
    pub livekit_url: String,
    pub livekit_api_key: String,
    pub livekit_api_secret: String,
    /// How often (seconds) the relay refreshes the NIP-29 `kind:39004`
    /// participant lists from the LiveKit Room Service API. Webhooks
    /// (`/.well-known/nip29/livekit/webhook`) refresh immediately; the
    /// poll reconciles.
    pub livekit_participants_interval_secs: u64,
    /// Explicit allowlist of NIP numbers; empty means "all except disabled".
    pub enabled_nips: Vec<u16>,
    pub disabled_nips: Vec<u16>,
    /// When true, ephemeral events (NIP-01 kinds 20000-29999) are rejected
    /// at publish time instead of being forwarded live.
    pub reject_ephemeral: bool,
    /// When true, NIP-34 git events (kinds 1617-1633, 30617/30618) are
    /// accepted and NIP-34 is advertised in the NIP-11 document. Default
    /// false: the kinds are rejected and NIP-34 is not advertised.
    pub enabled_git: bool,
    /// Enable the Buzz desktop compatibility layer: the HTTP bridge
    /// (`/info`, `/query`, `/events`, `/count`), the NIP-CL/NIP-CW
    /// extensions and the Buzz DM commands. Default false: the bridge
    /// routes are not served, so a stock Buzz client cannot use the relay.
    pub enabled_buzz: bool,
    /// Advertise NIP-43 (relay membership) in NIP-11 even when the relay is
    /// open. NIP-43 is automatically advertised on a `restrict_relay`
    /// allowlist relay, because that is when membership is actually
    /// enforced. Set this true for a role-managed relay that wants
    /// NIP-43-aware clients to treat it as a closed community without
    /// turning on the allowlist. Default false.
    pub advertise_nip43: bool,
    /// Events must carry at least this many leading zero bits in their id
    /// to be accepted (0 disables the check).
    pub require_pow: u8,
    /// Spam defense: a pubkey's first accepted event is recorded, and
    /// events from pubkeys first seen less than this many seconds ago are
    /// rejected with `restricted: your account is too new` (0 disables).
    pub new_pubkey_min_age_secs: u64,
    /// Spam defense: a pubkey may publish at most this many events per
    /// minute (a sliding 60-second window). 0 disables the check. NIP-43
    /// join admissions count against the same window (the admit path
    /// returns before the ordinary publish-rate check, so it applies the
    /// limiter itself).
    pub max_events_per_min_per_pubkey: u64,
    /// Cap on the in-memory NIP-29 group store (active groups plus
    /// deleted-group markers). Must be at least 1 (unbounded stores would
    /// let group-id churn grow memory without limit).
    pub max_groups: usize,
    /// When true, connections must complete a NIP-42 AUTH exchange before
    /// they may publish or subscribe, and REST API reads require a NIP-98
    /// authorization.
    pub require_auth: bool,
    /// Send a NIP-42 auth-request challenge when a connection arrives
    /// without authentication.
    pub send_auth_challenge: bool,
    /// When true, NIP-78 application-specific events (kinds 78 and 30078)
    /// require the NIP-42 AUTH flow before they are accepted, and are only
    /// served to the authenticated owner (the event author's pubkey).
    pub enabled_nip78_auth: bool,
    /// When true, kind:1 events authored by the admin pubkey (`relay.pubkey`)
    /// are executed as operator commands: content
    /// "/relay allow/deny <npub1...|hex>" edits the relay access lists and
    /// "/blossom allow/deny <npub1...|hex>" edits the Blossom upload
    /// allowlist, without the CLI. The relay answers each command with a
    /// kind:1111 event signed with `relay.private_key` (tagged to the
    /// command).
    pub enabled_command_events: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    /// Hostname (Host header) dedicated to the REST API. When set, requests
    /// whose Host header matches this value are served only the `/api/v1`
    /// routes, and requests for any other host never reach them: the API
    /// and the WebSocket relay are split by hostname on the same port
    /// (e.g. `api.example.com` vs `relay.example.com`). Empty = the API is
    /// served on every host, next to the WebSocket endpoint.
    pub api_host: String,
    /// Expose Prometheus metrics on `GET /metrics` (text format). Served on
    /// the API host when one is configured; without `api_host` the metrics
    /// are public on every host.
    pub metrics_enabled: bool,
    /// Omit the exact software version from the NIP-11 document.
    pub omit_version: bool,
    /// Which paths serve the WebSocket endpoint (and the NIP-11 document):
    /// `root` (default) serves `/` only (the legacy `/ws` and `/ws/` paths
    /// are no longer served); `inbox-outbox` serves only `/inbox` and
    /// `/outbox`; `all` serves all of them. The inbox and outbox paths let
    /// a relay advertise distinct endpoints for the inbox/outbox routing
    /// model (e.g. `wss://relay.example.com/inbox`).
    pub ws_paths: String,
    /// Write policy for events published through `/inbox` (only enforced
    /// when the path is served): `any` accepts events carrying at least
    /// one `p` tag (addressed to anyone); `relay` accepts only events that
    /// `p`-tag the relay's own pubkey (which requires `relay.private_key`).
    /// Events published through `/outbox` always require NIP-42 auth and
    /// must be authored by the authenticated pubkey.
    pub inbox_write_policy: String,
    /// Write policy for events published through `/outbox` (only enforced
    /// when the path is served): `any` accepts events authored by any
    /// NIP-42-authenticated pubkey of the connection; `relay` accepts only
    /// events authored by the relay's own pubkey (which requires
    /// `relay.private_key`), making `/outbox` a pure relay outbox.
    pub outbox_write_policy: String,
    /// Trusted reverse-proxy addresses or CIDR ranges (e.g.
    /// `["127.0.0.1/32", "::1/128"]`). When the TCP peer matches one, the
    /// client address used by the per-IP caps, the per-IP connection rate
    /// limit, `blockip` and the connection logs is taken from the
    /// right-most untrusted `X-Forwarded-For` entry (falling back to the
    /// peer when the header is absent or malformed). Empty (the default)
    /// trusts no proxy. Never list an address that clients can reach
    /// directly: they could then spoof `X-Forwarded-For` and bypass the
    /// per-IP limits. Read at startup — changing it requires a restart.
    pub trusted_proxies: Vec<String>,
    /// HTML file served to a plain browser GET of the relay URL instead of
    /// the built-in decoy page (requests asking for
    /// `application/nostr+json` still get the NIP-11 document, and
    /// WebSocket upgrades are unaffected). Empty (the default) keeps the
    /// decoy. Read on demand and re-read when the file changes, so an
    /// external generator can rewrite it without a restart; the setting
    /// itself applies on SIGHUP. Must be a regular file (symlinks are not
    /// followed) of at most 8 MiB, else the decoy is served.
    pub landing_page_file: String,
    /// Directory whose files are served under `/assets/<name>` (images,
    /// CSS, scripts for the landing page). Only flat file names of ASCII
    /// letters, digits, `.`, `_` and `-` are served (no subdirectories, no
    /// hidden files, symlinks not followed, at most 8 MiB each). Empty (the
    /// default) disables the route. Fixed at startup — requires a restart.
    pub assets_dir: String,
}

/// NIP-86 management RPC settings: served on the relay port (there is no
/// separate management port), the bearer token / admin pubkey
/// authentication, and the request body limit.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RpcConfig {
    pub management_token: String,
    /// Admin pubkey for NIP-98 authenticated management calls.
    pub admin_pubkey: String,
    /// Body limit for the NIP-86 JSON-RPC handler.
    pub max_admin_body_bytes: usize,
}

/// Hard ceiling for `limits.max_created_at_future_secs` (7 days). A larger
/// window lets an event with `created_at = u64::MAX` be stored: that value
/// is NIP-77's "infinity" bound sentinel, so a real event would sit at the
/// unbounded end of every negentropy range.
pub(crate) const MAX_CREATED_AT_FUTURE_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    pub max_connections: usize,
    /// Per-source-IP cap on WebSocket connections: a single host cannot
    /// consume the whole connection budget (a socket flood from one IP
    /// would otherwise evict legitimate clients). 0 = no per-IP cap.
    pub max_connections_per_ip: usize,
    /// Maximum accepted WebSocket message size in bytes.
    pub max_ws_message_bytes: usize,
    /// Per-connection kernel receive buffer (KiB, 0 = kernel default).
    /// Larger buffers let the relay absorb a publishing burst while it
    /// commits a batch, which keeps the batch size (and the number of
    /// commits) high for a fast publisher. The buffer only consumes real
    /// kernel memory while data is actually queued, so a large value does
    /// not cost idle connections anything.
    pub socket_recv_buffer_kb: u32,
    /// Per-connection kernel send buffer (KiB, 0 = kernel autotuning).
    /// The default lets the kernel grow the buffer for large downloads
    /// (Blossom media): an explicit small value disables autotuning and
    /// caps a single connection's throughput at roughly
    /// `buffer / RTT`, which made 1 MiB loopback downloads an order of
    /// magnitude slower. Set a non-zero value only to bound per-connection
    /// kernel memory on a host with very many concurrently sending clients.
    pub socket_send_buffer_kb: u32,
    pub max_filters: usize,
    pub max_subscriptions: usize,
    pub max_limit: usize,
    /// NIP-45 COUNT: upper bound for the returned count.
    pub max_count: usize,
    pub max_sub_id_len: usize,
    pub max_content_bytes: usize,
    pub max_tags: usize,
    pub max_tag_value_bytes: usize,
    /// Events whose created_at is more than this many seconds in the future
    /// are rejected as invalid (OK `invalid:`).
    pub max_created_at_future_secs: u64,
    /// NIP-77: maximum number of records a single NEG-OPEN may process.
    pub max_neg_items: usize,
    /// Maximum total bytes of subscription filters held by a single
    /// connection.
    pub max_sub_bytes: usize,
    /// NIP-29: reject group events whose created_at is older than this many
    /// seconds (late publication prevention); 0 disables the check.
    pub group_late_publish_secs: u64,
    /// REST API: maximum number of concurrent `/api/v1` requests being
    /// served at once. Requests beyond this limit fail fast with `503`
    /// instead of queuing, so a flood of API traffic cannot stall the
    /// WebSocket subscribers (which share the same database).
    pub max_api_concurrent: usize,
    /// REST API: maximum number of queued-but-unprocessed `/api/v1`
    /// requests waiting for the dedicated API reader thread. Beyond this
    /// the request fails fast with an empty result instead of piling up in
    /// memory. Independent from the WebSocket-side queue caps, and applied
    /// live on SIGHUP reload.
    pub max_api_queue_msgs: usize,
    /// REST API: upper bound for the `limit` query parameter (0 = no bound).
    pub max_api_limit: usize,
    /// REST API: upper bound for the `offset` query parameter (0 = no bound).
    pub max_api_offset: usize,
    /// REST API: maximum rows one `/api/v1` query may prefetch while
    /// paginating over hidden events (the over-fetch window is
    /// `offset + limit + 1`, and every row is a full event in memory).
    /// Requests whose window exceeds this bound are rejected with `400`
    /// instead of pinning that much memory per concurrent request.
    /// The default (55_001) covers the default `max_api_offset` plus
    /// `max_api_limit` plus one, so the advertised offset window stays
    /// serviceable without tuning; `0` = no bound.
    pub max_api_fetch: usize,
    /// REST API: maximum length of the `search` query parameter in bytes
    /// (0 = no bound).
    pub max_api_search_bytes: usize,
    /// Maximum bytes of outgoing messages queued for a single connection
    /// before new ones are dropped (protects memory against slow readers).
    pub max_out_queue_bytes: usize,
    /// Seconds a connection may stay idle (no inbound frames) before it is
    /// closed. When non-zero the relay also sends periodic WebSocket PINGs so
    /// an alive-but-silent subscriber keeps its slot and dead peers are
    /// detected and reaped; 0 disables the idle timeout entirely.
    pub ws_idle_timeout_secs: u64,
    /// Live fan-out: events are accumulated and broadcast in batches of at
    /// most `live_batch_size` events every `live_batch_interval_ms`, so that
    /// idle connections wake up once per batch instead of once per event.
    pub live_batch_interval_ms: u64,
    pub live_batch_size: usize,
    /// Bounded queue for events waiting to be broadcast live; publishers
    /// wait for capacity when it is full so accepted events are not lost.
    pub live_buffer: usize,
    /// HTTP/1.1 header read timeout in seconds: a connection that does not
    /// deliver a complete request head within this window is closed
    /// (slow-loris defense). Applies to every HTTP connection, WebSocket
    /// upgrades included.
    pub http_read_timeout_secs: u64,
    /// Per-IP cap on new connections per second (all protocols). A host
    /// opening sockets faster than this is refused until the window slides.
    /// 0 disables the check.
    pub max_connections_per_sec_per_ip: u64,
    /// Byte budget for a single REQ response (the stored events delivered
    /// for one subscription). Responses larger than this are cut off with
    /// a `CLOSED ... response too large` reply so a slow reader cannot
    /// pin unbounded memory; 0 disables the budget. The REST API query
    /// endpoints enforce the same budget per page (the page is cut with
    /// `more` still set, so the client continues from the returned count).
    pub max_req_response_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub path: PathBuf,
    pub max_dbs: u32,
    pub max_readers: u32,
    /// Memory map size in bytes. The map is opened at `max_map_size` (a
    /// sparse virtual-address reservation), so this value only acts as a
    /// floor: the actual map is never smaller than this or `max_map_size`.
    pub map_size: usize,
    /// Memory map ceiling in bytes. The map is opened at this size once and
    /// never resized at runtime: the reservation is virtual address space
    /// (sparse file), so physical memory and disk grow only with the data
    /// actually written.
    pub max_map_size: usize,
    pub purge_interval_secs: u64,
    /// How many threads serve the WebSocket reader queue (REQ/COUNT/NEG
    /// scans and the small lookups). More threads parallelize query
    /// serving across cores; the scans share LMDB read transactions, so
    /// they never take the write lock.
    pub reader_threads: usize,
    /// Enable the NIP-50 full-text word index.
    pub search_index: bool,
    /// How many words of each event's content are added to the NIP-50
    /// search index.
    pub max_indexed_words: usize,
    /// Write the per-event metadata header used by the scan prefilter
    /// (kind/created_at/pubkey/expiry). Disabling it removes one random
    /// index write per event — the ingest cost stays flat as the database
    /// grows — and the scan falls back to the full parse for the prefilter
    /// checks.
    pub meta_index: bool,
    /// Initial per-connection WebSocket read/write buffer size in bytes
    /// (the buffers grow on demand; the name predates the current use).
    /// Must stay strictly below [`Config::ws_max_write_buffer_bytes`]: the
    /// WebSocket stack asserts that ordering on every upgrade, so
    /// `validate` rejects a value at or above the bound.
    pub db_buffer_size: usize,
    /// Seconds a database request may wait before timing out (0 = wait
    /// forever). A timeout keeps the relay responsive even when the storage
    /// is stuck: the request fails with a clear error instead of hanging.
    pub db_request_timeout_secs: u64,
    /// Skip the synchronous disk flush after every write batch (LMDB
    /// `MDB_NOSYNC`). Writes land in the OS page cache and are flushed by
    /// the kernel later: commits cost microseconds instead of an fsync, at
    /// the cost of durability and integrity. A power loss or OS crash can
    /// lose acknowledged writes; if the OS persists the meta page before
    /// the data pages it references, the database can be left corrupt
    /// (restore from a backup). The writer force-syncs about once per
    /// second, which bounds the loss window but not the ordering risk. The
    /// default (false) flushes every batch.
    pub disabled_fsync: bool,
    /// Overload protection: when the database thread's queue holds more than
    /// this many pending messages (or `max_db_queue_events` events), new
    /// database requests fail fast instead of accumulating in memory.
    pub max_db_queue_msgs: usize,
    pub max_db_queue_events: usize,
    /// The same overload protection in bytes, applied to the queued payloads
    /// (event fields on the writer queue, filter fields on the reader/API
    /// queues): a queue full of maximum-size messages would otherwise reach
    /// `max_db_queue_events` (or `max_db_queue_msgs`) long after it already
    /// exhausted memory. `0` disables the byte cap.
    pub max_db_queue_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
    pub pid_file: PathBuf,
    pub log_file: PathBuf,
    pub stats_file: PathBuf,
    pub stats_interval_secs: u64,
    /// Rotate the log file when it grows past this many bytes (0 disables
    /// rotation). The old file is renamed to `.1` and older backups shift up
    /// to `max_log_files` backups.
    pub max_log_size_bytes: u64,
    /// Number of rotated log backups to keep (each is the previous generation
    /// of the log file).
    pub max_log_files: u32,
}

impl Default for RelayConfig {
    fn default() -> Self {
        RelayConfig {
            name: "nostrfy".into(),
            description: "A minimal and stable Nostr relay".into(),
            pubkey: String::new(),
            contact: String::new(),
            icon: String::new(),
            post_policy: String::new(),
            private_key: String::new(),
            public_url: String::new(),
            livekit_url: String::new(),
            livekit_api_key: String::new(),
            livekit_api_secret: String::new(),
            livekit_participants_interval_secs: 15,
            enabled_nips: Vec::new(),
            disabled_nips: Vec::new(),
            reject_ephemeral: false,
            enabled_git: false,
            enabled_buzz: false,
            advertise_nip43: false,
            require_pow: 0,
            new_pubkey_min_age_secs: 0,
            max_events_per_min_per_pubkey: 0,
            max_groups: 1_000,
            require_auth: false,
            send_auth_challenge: true,
            enabled_nip78_auth: true,
            enabled_command_events: false,
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            host: "127.0.0.1".into(),
            port: 8080,
            api_host: String::new(),
            metrics_enabled: true,
            omit_version: false,
            ws_paths: "root".into(),
            inbox_write_policy: "any".into(),
            outbox_write_policy: "any".into(),
            trusted_proxies: Vec::new(),
            landing_page_file: String::new(),
            assets_dir: String::new(),
        }
    }
}

impl Default for RpcConfig {
    fn default() -> Self {
        RpcConfig {
            management_token: String::new(),
            admin_pubkey: String::new(),
            max_admin_body_bytes: 64 * 1024,
        }
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            max_connections: 10_000,
            max_connections_per_ip: 64,
            max_ws_message_bytes: 1 << 20,
            socket_recv_buffer_kb: 64,
            socket_send_buffer_kb: 0,
            max_filters: 20,
            max_subscriptions: 20,
            max_limit: 500,
            max_count: 2_000,
            max_sub_id_len: 64,
            max_content_bytes: 64 * 1024,
            max_tags: 2_000,
            max_tag_value_bytes: 1_024,
            max_created_at_future_secs: 60 * 60,
            max_neg_items: 100_000,
            max_sub_bytes: 1 << 20,
            group_late_publish_secs: 3_600,
            max_api_concurrent: 8,
            max_api_queue_msgs: 512,
            max_api_limit: 5_000,
            max_api_offset: 50_000,
            // offset + limit + 1 (50_000 + 5_000 + 1), so the largest
            // offset allowed by `max_api_offset` is actually servable:
            // the server rejects a query whose over-fetch window exceeds
            // `max_api_fetch` with 400 even when the offset itself is
            // within `max_api_offset`.
            max_api_fetch: 55_001,
            max_api_search_bytes: 2_048,
            max_out_queue_bytes: 256 * 1024,
            ws_idle_timeout_secs: 300,
            live_batch_interval_ms: 20,
            live_batch_size: 32,
            live_buffer: 65_536,
            http_read_timeout_secs: 30,
            max_connections_per_sec_per_ip: 0,
            max_req_response_bytes: 32 * 1024 * 1024,
        }
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        DatabaseConfig {
            path: PathBuf::from("./data"),
            max_dbs: 32,
            max_readers: 128,
            map_size: 1024 * 1024 * 1024,
            // 1 TiB of virtual address space; the actual disk usage grows
            // only with the stored data (sparse file).
            max_map_size: 1024 * 1024 * 1024 * 1024,
            purge_interval_secs: 300,
            reader_threads: 2,
            search_index: true,
            max_indexed_words: 32,
            meta_index: true,
            db_buffer_size: 2_048,
            db_request_timeout_secs: 30,
            disabled_fsync: false,
            max_db_queue_msgs: 4_096,
            max_db_queue_events: 262_144,
            max_db_queue_bytes: 256 * 1024 * 1024,
        }
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        DaemonConfig {
            pid_file: PathBuf::from("./nostrfy.pid"),
            log_file: PathBuf::from("./nostrfy.log"),
            stats_file: PathBuf::from("./nostrfy.stats.json"),
            stats_interval_secs: 5,
            max_log_size_bytes: 50 * 1024 * 1024,
            max_log_files: 5,
        }
    }
}

/// Legacy config aliases: `(old section, old key, new section, new key)`.
/// A config written for an older layout is accepted: the old value is
/// applied to the new location with a deprecation warning (the warning
/// also tells the operator which key to use next time).
const LEGACY_ALIASES: &[(&str, &str, &str, &str)] = &[
    ("relay", "enable_git", "relay", "enabled_git"),
    // These two lived under `[server]` before the RPC settings moved to
    // `[rpc]`: without the alias an upgraded config silently lost its
    // management credentials (NIP-86 became unusable).
    ("server", "management_token", "rpc", "management_token"),
    ("server", "admin_pubkey", "rpc", "admin_pubkey"),
    ("server", "require_auth", "relay", "require_auth"),
    (
        "server",
        "send_auth_challenge",
        "relay",
        "send_auth_challenge",
    ),
    ("limits", "require_pow", "relay", "require_pow"),
    (
        "limits",
        "new_pubkey_min_age_secs",
        "relay",
        "new_pubkey_min_age_secs",
    ),
    (
        "limits",
        "max_events_per_min_per_pubkey",
        "relay",
        "max_events_per_min_per_pubkey",
    ),
    ("limits", "max_groups", "relay", "max_groups"),
    (
        "limits",
        "max_ws_message_size",
        "limits",
        "max_ws_message_bytes",
    ),
    ("limits", "count_limit", "limits", "max_count"),
    ("limits", "neg_max_items", "limits", "max_neg_items"),
    (
        "limits",
        "max_created_at_future",
        "limits",
        "max_created_at_future_secs",
    ),
    (
        "limits",
        "max_conn_per_sec_per_ip",
        "limits",
        "max_connections_per_sec_per_ip",
    ),
    (
        "limits",
        "api_max_concurrent",
        "limits",
        "max_api_concurrent",
    ),
    ("limits", "api_max_limit", "limits", "max_api_limit"),
    ("limits", "api_max_offset", "limits", "max_api_offset"),
    (
        "limits",
        "api_max_search_bytes",
        "limits",
        "max_api_search_bytes",
    ),
    (
        "limits",
        "max_admin_body_bytes",
        "rpc",
        "max_admin_body_bytes",
    ),
    (
        "limits",
        "max_indexed_words",
        "database",
        "max_indexed_words",
    ),
    ("limits", "buffer_size", "database", "db_buffer_size"),
    (
        "limits",
        "db_request_timeout_secs",
        "database",
        "db_request_timeout_secs",
    ),
    ("limits", "db_queue_msgs", "database", "max_db_queue_msgs"),
    (
        "limits",
        "db_queue_events",
        "database",
        "max_db_queue_events",
    ),
    ("database", "map_max_size", "database", "max_map_size"),
    (
        "daemon",
        "log_max_size_bytes",
        "daemon",
        "max_log_size_bytes",
    ),
    ("daemon", "log_max_files", "daemon", "max_log_files"),
];

/// A checked integer cast for the alias application: the legacy values
/// were previously validated by serde's field types (a negative or
/// overflowing value failed the whole config load), so an alias must not
/// silently wrap one into a huge number. On failure the value degrades to
/// the safe default (0) — the config validation rejects the resulting
/// zero limits, and 0 means "disabled" for the policy knobs — but the
/// failure is warned about: 0 silently disables policies like PoW or the
/// publish rate limit, and the deprecation warning says the value is
/// applied.
fn alias_int<T: TryFrom<i64> + Default>(v: &toml::Value, key: &str) -> T {
    match v.as_integer().and_then(|i| T::try_from(i).ok()) {
        Some(value) => value,
        None => {
            log::warn!(
                "invalid value {v} for deprecated config key {key}; the field's default is used"
            );
            T::default()
        }
    }
}

/// A boolean legacy alias: a non-boolean value is warned about instead of
/// being silently dropped to `false` (an auth flag silently disabled is
/// worse than a loudly ignored value).
fn alias_bool(v: &toml::Value, key: &str, warnings: &mut Vec<String>) -> bool {
    match v.as_bool() {
        Some(b) => b,
        None => {
            warnings.push(format!(
                "deprecated config key {key} expects a boolean; the value was ignored"
            ));
            false
        }
    }
}

/// A string legacy alias: a non-string value is warned about instead of
/// being silently dropped to `""` (a credential silently cleared disables
/// NIP-86 while the operator believes it migrated).
fn alias_str(v: &toml::Value, key: &str, warnings: &mut Vec<String>) -> String {
    match v.as_str() {
        Some(s) => s.to_string(),
        None => {
            warnings.push(format!(
                "deprecated config key {key} expects a string; the value was ignored"
            ));
            String::new()
        }
    }
}

/// Applies the legacy aliases found in `raw` to `cfg`. The old keys are
/// recognized (never flagged as unknown) and their values land in the new
/// locations. Returns the warnings to log: one per applied alias, plus the
/// conflicts and invalid values.
fn apply_legacy_aliases(raw: &str, cfg: &mut Config) -> Vec<String> {
    let mut warnings = Vec::new();
    let Ok(value) = toml::from_str::<toml::Value>(raw) else {
        return warnings;
    };
    let Some(table) = value.as_table() else {
        return warnings;
    };
    for (old_section, old_key, new_section, new_key) in LEGACY_ALIASES {
        // The alias exists only when the deprecated key is actually in the
        // file: without this check every config that sets a current key
        // warned about the legacy key it never had.
        let Some(v) = table
            .get(*old_section)
            .and_then(toml::Value::as_table)
            .and_then(|section| section.get(*old_key))
        else {
            continue;
        };
        // An explicitly set current key wins over the deprecated alias: a
        // config mid-migration must not have the old value silently override
        // the new one.
        if table
            .get(*new_section)
            .and_then(toml::Value::as_table)
            .is_some_and(|section| section.contains_key(*new_key))
        {
            warnings.push(format!(
                "config key [{old_section}].{old_key} is deprecated and ignored because \
                 [{new_section}].{new_key} is set"
            ));
            continue;
        }
        warnings.push(format!(
            "config key [{old_section}].{old_key} is deprecated; use [{new_section}].{new_key} instead — the value is applied when it is valid"
        ));
        match (*old_section, *old_key) {
            ("server", "management_token") => {
                cfg.rpc.management_token = alias_str(v, "server.management_token", &mut warnings)
            }
            ("server", "admin_pubkey") => {
                cfg.rpc.admin_pubkey = alias_str(v, "server.admin_pubkey", &mut warnings)
            }
            ("relay", "enable_git") => {
                cfg.relay.enabled_git = alias_bool(v, "relay.enable_git", &mut warnings)
            }
            ("server", "require_auth") => {
                cfg.relay.require_auth = alias_bool(v, "server.require_auth", &mut warnings)
            }
            ("server", "send_auth_challenge") => {
                cfg.relay.send_auth_challenge =
                    alias_bool(v, "server.send_auth_challenge", &mut warnings)
            }
            ("limits", "require_pow") => {
                cfg.relay.require_pow = alias_int::<u8>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "new_pubkey_min_age_secs") => {
                cfg.relay.new_pubkey_min_age_secs =
                    alias_int::<u64>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "max_events_per_min_per_pubkey") => {
                cfg.relay.max_events_per_min_per_pubkey =
                    alias_int::<u64>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "max_groups") => {
                cfg.relay.max_groups = alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "max_ws_message_size") => {
                cfg.limits.max_ws_message_bytes =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "count_limit") => {
                cfg.limits.max_count = alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "neg_max_items") => {
                cfg.limits.max_neg_items =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "max_created_at_future") => {
                cfg.limits.max_created_at_future_secs =
                    alias_int::<u64>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "max_conn_per_sec_per_ip") => {
                cfg.limits.max_connections_per_sec_per_ip =
                    alias_int::<u64>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "api_max_concurrent") => {
                cfg.limits.max_api_concurrent =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "api_max_limit") => {
                cfg.limits.max_api_limit =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "api_max_offset") => {
                cfg.limits.max_api_offset =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "api_max_search_bytes") => {
                cfg.limits.max_api_search_bytes =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "max_admin_body_bytes") => {
                cfg.rpc.max_admin_body_bytes =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "max_indexed_words") => {
                cfg.database.max_indexed_words =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "buffer_size") => {
                cfg.database.db_buffer_size =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "db_request_timeout_secs") => {
                cfg.database.db_request_timeout_secs =
                    alias_int::<u64>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "db_queue_msgs") => {
                cfg.database.max_db_queue_msgs =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("limits", "db_queue_events") => {
                cfg.database.max_db_queue_events =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("database", "map_max_size") => {
                cfg.database.max_map_size =
                    alias_int::<usize>(v, &format!("[{old_section}].{old_key}"))
            }
            ("daemon", "log_max_size_bytes") => {
                cfg.daemon.max_log_size_bytes =
                    alias_int::<u64>(v, &format!("[{old_section}].{old_key}"))
            }
            ("daemon", "log_max_files") => {
                cfg.daemon.max_log_files =
                    alias_int::<u32>(v, &format!("[{old_section}].{old_key}"))
            }
            _ => {}
        }
    }
    warnings
}

/// Formats a TOML parse error without echoing the offending source line.
///
/// The `toml` crate's `Display` appends the raw line and a caret, and a
/// broken secret line (`relay.private_key`, `rpc.management_token`,
/// `relay.livekit_api_secret`, the S3 keys, ...) must never be copied into
/// stderr or the relay's log: the config file is kept `0600`, but the daemon
/// log is world-readable and a SIGHUP reload failure is logged there. The
/// message and the line/column are kept so the file can still be fixed.
pub(crate) fn toml_error_message(error: &toml::de::Error, raw: &str) -> String {
    let message = error.message();
    let Some(span) = error.span() else {
        return message.to_string();
    };
    let start = span.start.min(raw.len());
    let Some(prefix) = raw.get(..start) else {
        // The span points inside a multibyte character: the location cannot
        // be derived, but the message alone is still actionable.
        return message.to_string();
    };
    let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
    let column = prefix.rfind('\n').map_or_else(
        || prefix.chars().count(),
        |i| prefix[i + 1..].chars().count(),
    ) + 1;
    format!("{message} (at line {line}, column {column})")
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| config_err(format!("cannot read {}: {e}", path.display())))?;
        let mut cfg: Config = toml::from_str(&raw).map_err(|e| {
            config_err(format!(
                "invalid {}: {}",
                path.display(),
                toml_error_message(&e, &raw)
            ))
        })?;
        // Deprecated keys from older config layouts are applied to their new
        // locations (with a warning per key). This must run right after the
        // parse so a migrated config behaves as written instead of silently
        // keeping the defaults for fields whose old key is recognized as
        // "known" by the unknown-key warning.
        for warning in apply_legacy_aliases(&raw, &mut cfg) {
            log::warn!("{warning}");
        }
        cfg.normalize_identity_keys();
        for warning in warn_unknown_fields(&raw) {
            log::warn!("{warning}");
        }
        if let Some(warning) = Self::loose_config_permissions_warning(path, &cfg) {
            log::warn!("{warning}");
        }
        // Container platforms inject secrets at runtime (Fly secrets, Docker
        // secrets, Kubernetes, cloud secret managers). Apply them after the
        // file checks so the file-permission warning describes the file, not
        // secrets that never touch it.
        cfg.apply_secret_env_overrides(|key| std::env::var(key).ok());
        Ok(cfg)
    }

    /// Applies the `NOSTRFY_*` secret environment variables over the config
    /// file. Empty values are ignored (they do not clear a file value). The
    /// environment wins so the image/config can stay secret-free; docs list
    /// the supported names.
    fn apply_secret_env_overrides<E>(&mut self, mut get: E)
    where
        E: FnMut(&str) -> Option<String>,
    {
        fn take(get: &mut impl FnMut(&str) -> Option<String>, key: &str) -> Option<String> {
            get(key)
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        }
        if let Some(v) = take(&mut get, "NOSTRFY_RELAY_PRIVATE_KEY") {
            self.relay.private_key = v;
        }
        if let Some(v) = take(&mut get, "NOSTRFY_RPC_MANAGEMENT_TOKEN") {
            self.rpc.management_token = v;
        }
        if let Some(v) = take(&mut get, "NOSTRFY_LIVEKIT_API_SECRET") {
            self.relay.livekit_api_secret = v;
        }
        if let Some(v) = take(&mut get, "NOSTRFY_BLOSSOM_S3_ACCESS_KEY") {
            self.blossom.s3_access_key = v;
        }
        if let Some(v) = take(&mut get, "NOSTRFY_BLOSSOM_S3_SECRET_KEY") {
            self.blossom.s3_secret_key = v;
        }
    }

    /// The warning for a config file that carries secrets but is readable
    /// by group/other, or `None` when the file is fine (or has no secrets).
    ///
    /// A hand-written config is not created by `nostrfy init`, so its mode
    /// is whatever the editor/umask left behind. The docs promise the file
    /// is kept `0600`; warn instead of failing so an existing deployment
    /// (for example a deliberate group-readable file without secrets) keeps
    /// working.
    fn loose_config_permissions_warning(path: &Path, cfg: &Config) -> Option<String> {
        let has_secrets = !cfg.relay.private_key.trim().is_empty()
            || !cfg.rpc.management_token.trim().is_empty()
            || !cfg.relay.livekit_api_secret.trim().is_empty()
            || !cfg.blossom.s3_access_key.trim().is_empty()
            || !cfg.blossom.s3_secret_key.trim().is_empty();
        if !has_secrets {
            return None;
        }
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).ok()?.permissions().mode();
        if mode & 0o077 == 0 {
            return None;
        }
        Some(format!(
            "{} contains secrets but is accessible to other users (mode {:04o});              restrict it with `chmod 600 {}`",
            path.display(),
            mode & 0o7777,
            path.display()
        ))
    }

    /// Canonicalizes configured public keys at the configuration boundary.
    /// Runtime authorization then compares one canonical representation.
    pub fn normalize_identity_keys(&mut self) {
        self.relay.pubkey = self.relay.pubkey.trim().to_ascii_lowercase();
        self.rpc.admin_pubkey = self.rpc.admin_pubkey.trim().to_ascii_lowercase();
    }

    pub fn write_default(path: &Path) -> Result<()> {
        let cfg = Config::default();
        let toml = toml::to_string_pretty(&cfg)
            .map_err(|e| config_err(format!("cannot serialize config: {e}")))?;
        // `create_new` with `O_NOFOLLOW` refuses to follow a pre-created
        // symlink (the documented `/tmp` path made the old exists+write
        // pair a clobber primitive) and avoids the exists/open race. The
        // file will hold secrets later (relay private key, S3 keys, the
        // management token), so create it 0600 atomically instead of
        // chmod-ing a world-readable file after the write.
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW);
        let mut file = options.open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                config_err(format!(
                    "{} already exists, refusing to overwrite",
                    path.display()
                ))
            } else {
                config_err(format!("cannot create {}: {e}", path.display()))
            }
        })?;
        file.write_all(toml.as_bytes())
            .map_err(|e| config_err(format!("cannot write {}: {e}", path.display())))?;
        // Keep the exact mode even if the platform ignored `mode` (some
        // filesystems mask it). `File::set_permissions` uses the open
        // descriptor, so a symlink swapped in after `open` cannot redirect
        // the chmod to another path.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }

    /// Resolves every relative path against the config file directory so that
    /// paths stay valid after the daemon changes its working directory.
    ///
    /// An empty path stays empty: anchoring it to the config directory would
    /// make [`Self::validate`]'s "must not be empty" checks unreachable and
    /// silently open the database (or write the pid/log/stats files) next to
    /// the config instead of failing loudly.
    pub fn absolutize_paths(&mut self, config_path: &Path) {
        let base = match config_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                std::fs::canonicalize(parent).unwrap_or_else(|_| PathBuf::from(parent))
            }
            _ => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        };
        let abs = |p: PathBuf| -> PathBuf {
            if p.as_os_str().is_empty() {
                return p;
            }
            let joined = if p.is_absolute() { p } else { base.join(p) };
            // Drop `.` components so a `./landing.html` string does not
            // become `/tmp/x/./landing.html` (the string fields cannot
            // compare component-wise like a PathBuf).
            joined.components().collect()
        };
        self.database.path = abs(self.database.path.clone());
        self.daemon.pid_file = abs(self.daemon.pid_file.clone());
        self.daemon.log_file = abs(self.daemon.log_file.clone());
        self.daemon.stats_file = abs(self.daemon.stats_file.clone());
        // The daemon runs with CWD "/" (see the daemonize step): a
        // relative Blossom storage path must be anchored to the config
        // directory, or the blobs would land in the root filesystem.
        self.blossom.local_path = abs(self.blossom.local_path.clone());
        // The landing page and asset directory are also read after the
        // daemon changes its working directory: anchor non-empty relative
        // paths to the config file directory.
        for path in [
            &mut self.server.landing_page_file,
            &mut self.server.assets_dir,
        ] {
            let trimmed = path.trim();
            if trimmed.is_empty() {
                continue;
            }
            let resolved = abs(PathBuf::from(trimmed));
            *path = resolved.to_string_lossy().into_owned();
        }
    }

    /// The set of NIPs this relay claims to support (NIP-11).
    ///
    /// Only NIPs with actual relay-side behaviour are advertised: the NIP-11
    /// spec says client-side NIPs SHOULD NOT be advertised, and advertising
    /// them misleads clients (e.g. into relying on NIP-02 or NIP-05 features
    /// this relay does not provide).
    pub fn effective_supported_nips(&self, access: &AccessControl) -> Vec<u16> {
        let base = if !self.relay.enabled_nips.is_empty() {
            self.relay
                .enabled_nips
                .iter()
                .copied()
                .filter(|num| RELAY_NIPS.contains(num))
                .collect::<Vec<_>>()
        } else {
            RELAY_NIPS
                .iter()
                .copied()
                .filter(|num| !self.relay.disabled_nips.contains(num))
                .collect::<Vec<_>>()
        };
        // NIPs whose relay-side behaviour needs the relay's own key (NIP-29
        // group metadata, NIP-43 role/membership events, NIP-66 discovery
        // publication) are not advertised without it; NIP-86 is not
        // advertised without management credentials (every RPC call would be
        // refused).
        let relay_has_key = !self.relay.private_key.trim().is_empty();
        let rpc_usable = !self.rpc.management_token.trim().is_empty()
            || !self.rpc.admin_pubkey.trim().is_empty();
        base.into_iter()
            .filter(|nip| {
                if !relay_has_key && matches!(nip, 29 | 43 | 66) {
                    return false;
                }
                // NIP-43 is about *enforced* relay membership. An open
                // relay that merely stores role metadata must not advertise
                // it: Buzz and other NIP-43-aware clients would then gate
                // onboarding on kind:13534 and reject every pubkey that is
                // not an assigned role member. The allowlist (`restrict_relay`)
                // is an enforced membership set, and `advertise_nip43` is the
                // explicit opt-in for role-managed relays.
                if *nip == 43 && !(access.restrict_relay || self.relay.advertise_nip43) {
                    return false;
                }
                if !rpc_usable && *nip == 86 {
                    return false;
                }
                if let Some(required) = Self::nip_required_kinds(*nip) {
                    // A few NIPs are only usable as a whole (the private
                    // message and wallet flows): every required kind must
                    // be allowed, or advertising the NIP promises a broken
                    // flow just because an auxiliary kind survived.
                    required
                        .iter()
                        .all(|k| self.is_kind_effectively_allowed(*k, access))
                } else if let Some(kinds) = Self::nip_kinds(*nip) {
                    // The rest are partially usable: any accepted kind
                    // keeps the NIP advertised.
                    kinds
                        .iter()
                        .any(|k| self.is_kind_effectively_allowed(*k, access))
                } else {
                    // No associated publishable kinds (NIP-11, NIP-42/98
                    // whose auth events are verified outside the publish
                    // path, NIP-86, or NIPs like NIP-33 whose range cannot
                    // be enumerated against block lists) — always advertised
                    // when enabled. A restrictive `allowed_kinds` may
                    // therefore still advertise these; the kind filter
                    // itself is still enforced on writes.
                    true
                }
            })
            .collect()
    }

    fn is_kind_effectively_allowed(&self, kind: u64, access: &AccessControl) -> bool {
        if !access.allows_kind(kind) {
            return false;
        }
        if !self.relay.enabled_git && Self::is_git_kind(kind) {
            return false;
        }
        if self.relay.reject_ephemeral
            && (20000..30000).contains(&kind)
            && !Self::is_ephemeral_exempt(kind)
        {
            return false;
        }
        true
    }

    /// The NIP-34 git event kinds. `enable_git` gates them at publish time
    /// and (via [`Self::is_kind_effectively_allowed`]) drops NIP-34 from
    /// the advertised list when disabled.
    pub(crate) fn is_git_kind(kind: u64) -> bool {
        matches!(
            kind,
            1617 // NIP-34 Patches
                | 1618 // Pull Requests
                | 1619 // Pull Request Updates
                | 1621 // Issues
                | 1622 // Git Replies (deprecated)
                | 1630
                ..=1633 // Status
                | 30617 // Repository announcements
                | 30618 // Repository state announcements
        )
    }

    fn is_ephemeral_exempt(kind: u64) -> bool {
        matches!(
            kind,
            22242 // NIP-42 AUTH
                | 27235 // NIP-98 HTTP auth
                | crate::nips::nip43::JOIN
                | crate::nips::nip43::INVITE
                | crate::nips::nip43::LEAVE
                | 24133 // NIP-46 Nostr Connect
                | 23194 // NIP-47 wallet request
                | 23195 // NIP-47 wallet response
                | 24242 // BUD-02 Blossom / NIP-B7 blobs
                | 21059 // NIP-59 ephemeral gift wrap
        )
    }

    /// NIPs whose advertised behaviour requires **every** listed kind.
    /// NIP-17 and NIP-59 both need the relay-visible gift wrap (1059): the
    /// rumor (14), seal (13), file message (15), DM relay list (10050) and
    /// ephemeral gift wrap (21059) are interior/auxiliary and must not keep
    /// a flow advertised when the wire kind is blocked. NIP-47 needs both
    /// the wallet request and response; wallet info (13194) is auxiliary.
    fn nip_required_kinds(nip: u16) -> Option<&'static [u64]> {
        match nip {
            // Only kind 1059 reaches the relay: kind 14 is an unsigned
            // rumor and kind 13 is the inner seal (neither is a stored wire
            // event). Requiring them hid a working NIP when an auxiliary
            // kind was blocked (L-9).
            17 => Some(&[1059]),
            47 => Some(&[23194, 23195]),
            59 => Some(&[1059]),
            _ => None,
        }
    }

    fn nip_kinds(nip: u16) -> Option<&'static [u64]> {
        match nip {
            1 => None, // core — always advertised
            9 => Some(&[5]),
            11 => None,
            13 => None,
            17 => Some(&[14, 15, 1059, 21059, 10050]),
            22 => Some(&[1111]),
            26 => None,
            29 => Some(&[
                // NIP-29 moderation range 9000-9020 (9003/9004/9006 and
                // 9011-9020 are reserved but admin-gated and stored like
                // any other moderation kind), 9021/9022 and 39000-39005.
                9000, 9001, 9002, 9003, 9004, 9005, 9006, 9007, 9008, 9009, 9010, 9011, 9012, 9013,
                9014, 9015, 9016, 9017, 9018, 9019, 9020, 9021, 9022, 39000, 39001, 39002, 39003,
                39004, 39005,
            ]),
            32 => Some(&[1985]),
            33 => None, // range 30000-39999 — not checked against kind block lists
            34 => Some(&[
                1617, 1618, 1619, 1621, 1622, 1630, 1631, 1632, 1633, 30617, 30618,
            ]),
            40 => None,
            42 => None, // AUTH message — verified outside the publish path
            43 => Some(&[8000, 8001, 28934, 28935, 28936, 33534, 13534]),
            45 => None,
            46 => Some(&[24133]),
            47 => Some(&[23194, 23195, 13194]),
            50 => None,
            57 => Some(&[9734, 9735]),
            59 => Some(&[1059, 21059, 13]),
            62 => Some(&[62]),
            65 => Some(&[10002]),
            66 => Some(&[30166, 10166]),
            67 => None,
            70 => None,
            77 => None,
            78 => Some(&[78, 30078]),
            84 => Some(&[9802]),
            85 => Some(&[30382, 30383, 30384, 30385, 10040]),
            86 => None,
            87 => Some(&[38000, 38172, 38173]),
            88 => Some(&[1018, 1068]),
            94 => Some(&[1063]),
            98 => None, // Authorization header — verified outside the publish path
            _ => None,
        }
    }

    /// The relay's own URL identity (host:port plus the optional public
    /// URL), used by the NIP-42/62/98 tag validations.
    pub fn relay_identity(&self) -> crate::nips::nip62::RelayIdentity<'_> {
        crate::nips::nip62::RelayIdentity::new(
            &self.server.host,
            self.server.port,
            &self.relay.public_url,
        )
    }

    pub fn nip_enabled(&self, num: u16) -> bool {
        if !self.relay.enabled_nips.is_empty() {
            return self.relay.enabled_nips.contains(&num);
        }
        !self.relay.disabled_nips.contains(&num)
    }

    /// Hard ceiling for `limits.live_buffer`: far below tokio's semaphore
    /// permit ceiling (`usize::MAX >> 3`, where the bounded channel would
    /// panic at startup) and already far past any real live-fan-out burst.
    const LIVE_BUFFER_CEILING: usize = 10_000_000;

    /// Validates the configuration values. Returns a clear error message for
    /// the first problem found, so `nostrfy check` and startup fail fast
    /// instead of misbehaving at runtime with a typo'd key or an impossible
    /// database layout.
    /// The outgoing-buffer bound for a WebSocket connection: the largest
    /// relay-generated message the stack must be able to write. A NIP-77
    /// `NEG-MSG` response carries every id of a queried range as hex (up to
    /// `limits.max_neg_items` ids) plus the JSON envelope; per-id worst case
    /// is 32 bytes as 64 hex chars, with the range headers amortized over
    /// the emitted ranges. The WebSocket stack asserts
    /// `max_write_buffer_size > write_buffer_size` on every upgrade, so
    /// `database.db_buffer_size` must stay strictly below this bound
    /// (`validate` rejects it otherwise); the server uses this value for
    /// `max_write_buffer_size`.
    pub fn ws_max_write_buffer_bytes(&self) -> usize {
        self.limits.max_ws_message_bytes.max(
            self.limits
                .max_neg_items
                .saturating_mul(80)
                .saturating_add(64 * 1024),
        )
    }

    pub fn validate(&self) -> Result<()> {
        // Hex key format checks.
        let hex32 = |value: &str, what: &str| -> Result<()> {
            if value.is_empty() {
                return Ok(());
            }
            match hex::decode(value) {
                Ok(b) if b.len() == 32 => Ok(()),
                _ => Err(config_err(format!(
                    "{what} must be 64 hex characters (32 bytes), got {value:?}"
                ))),
            }
        };
        hex32(&self.relay.pubkey, "relay.pubkey")?;
        hex32(&self.rpc.admin_pubkey, "rpc.admin_pubkey")?;

        // Secret key: must be a valid secp256k1 secret key when set.
        if !self.relay.private_key.is_empty() {
            let bytes = hex::decode(&self.relay.private_key)
                .map_err(|_| config_err("relay.private_key must be 64 hex characters"))?;
            if bytes.len() != 32 {
                return Err(config_err("relay.private_key must be 32 bytes"));
            }
            secp256k1::SecretKey::from_secret_bytes(bytes.try_into().expect("length checked"))
                .map_err(|_| config_err("relay.private_key is not a valid secp256k1 secret key"))?;
        }

        // Ports.
        if self.server.port == 0 {
            return Err(config_err("server.port must be between 1 and 65535"));
        }
        // WebSocket path selection.
        if !matches!(self.server.ws_paths.trim(), "root" | "inbox-outbox" | "all") {
            return Err(config_err(format!(
                "server.ws_paths must be \"root\", \"inbox-outbox\" or \"all\", got {:?}",
                self.server.ws_paths
            )));
        }
        // Inbox write policy.
        if !matches!(self.server.inbox_write_policy.trim(), "any" | "relay") {
            return Err(config_err(format!(
                "server.inbox_write_policy must be \"any\" or \"relay\", got {:?}",
                self.server.inbox_write_policy
            )));
        }
        // Outbox write policy.
        if !matches!(self.server.outbox_write_policy.trim(), "any" | "relay") {
            return Err(config_err(format!(
                "server.outbox_write_policy must be \"any\" or \"relay\", got {:?}",
                self.server.outbox_write_policy
            )));
        }
        // Trusted proxies: each entry must be a single IP or CIDR range.
        // A wildcard range (`/0`) is rejected outright: trusting every peer
        // would let any client spoof `X-Forwarded-For` and dodge the per-IP
        // limits.
        for entry in &self.server.trusted_proxies {
            if crate::util::TrustedProxy::parse(entry).is_none() {
                return Err(config_err(format!(
                    "server.trusted_proxies entries must be an IP address or CIDR range \
                     (e.g. \"127.0.0.1/32\" or \"10.0.0.0/8\"), got {entry:?}"
                )));
            }
        }
        // Host split hostnames must be bare hostnames: a scheme, path or
        // port in the config would never match a request Host header and
        // silently hide the split routes (or, worse, the whole API).
        for (name, value) in [
            ("server.api_host", self.server.api_host.as_str()),
            ("blossom.host", self.blossom.host.as_str()),
        ] {
            if value.trim().is_empty() {
                // A whitespace-only value is a config error: the runtime
                // treats it as non-empty, and the split routes would be
                // blocked on every host (the whole API silently 404s).
                if !value.is_empty() {
                    return Err(config_err(format!(
                        "{name} must be a bare hostname or empty, got {value:?}"
                    )));
                }
                continue;
            }
            // A bare hostname must only contain hostname characters: a
            // whitespace or control character (e.g. `api host` or a
            // trailing newline) could never match a request Host header
            // and would silently hide the whole API / Blossom server
            // (404 on every request). IPv6 literals keep their brackets
            // and colons; underscores are tolerated (common in practice).
            let valid_chars = value.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']')
            });
            // Brackets alone (`[]`, `[`, `]`) normalize to an empty host
            // that no request Host header can match: the split routes
            // would 404 everywhere, exactly what this check exists to
            // prevent.
            let empty_core = value.trim().trim_matches(['[', ']']).is_empty();
            if value.contains('/') || !valid_chars || empty_core || bare_host_has_port(value.trim())
            {
                return Err(config_err(format!(
                    "{name} must be a bare hostname (no scheme, port, path or whitespace), got {value:?}"
                )));
            }
        }
        // `server.api_host` and `blossom.host` split the same port by Host
        // header: the same hostname for both would make the relay's
        // WebSocket endpoint unreachable on it.
        if !self.server.api_host.trim().is_empty()
            && !self.blossom.host.trim().is_empty()
            && self
                .server
                .api_host
                .trim()
                .trim_matches(['[', ']'])
                .trim_end_matches('.')
                .eq_ignore_ascii_case(
                    self.blossom
                        .host
                        .trim()
                        .trim_matches(['[', ']'])
                        .trim_end_matches('.'),
                )
        {
            return Err(config_err(
                "server.api_host and blossom.host must be different hostnames",
            ));
        }

        // Blocked IPs must parse as IP addresses.
        for (ip, _) in self.access.blocked_ips.entries() {
            ip.parse::<std::net::IpAddr>().map_err(|_| {
                config_err(format!(
                    "access.blocked_ips contains an invalid IP address: {ip:?}"
                ))
            })?;
        }
        // NIP-86 grants seeded from the config must obey the same allowlist
        // as `assignmethod`: only moderation and read methods are grantable.
        // Warn and ignore anything else; the runtime gate also refuses such
        // a grant, so an older persisted snapshot can never widen a
        // non-admin caller's rights.
        for (pubkey, methods) in &self.access.method_grants {
            if !is_pubkey_or_npub(pubkey) {
                // Compatibility with older/edited configs: an invalid
                // *key* is dropped just like an invalid method, instead of
                // making the whole relay refuse to start after an upgrade
                // (the runtime gate would never grant it anyway).
                log::warn!(
                    "access.method_grants: {pubkey:?} is not a valid pubkey; \
                     use 64 lowercase hex characters or an npub1... — ignoring it"
                );
                continue;
            }
            for method in methods {
                if !crate::nips::nip86::GRANTABLE_METHODS.contains(&method.as_str()) {
                    log::warn!(
                        "access.method_grants: {pubkey} lists {method:?}, which is not grantable; \
                         only moderation and read methods can be granted — ignoring it"
                    );
                }
            }
        }

        // Database layout.
        if self.database.map_size > self.database.max_map_size {
            return Err(config_err(
                "database.map_size must not exceed database.max_map_size",
            ));
        }
        // `disabled_fsync` (LMDB MDB_NOSYNC) skips the fsync after each
        // commit: acknowledged writes can be lost, and a crash that leaves
        // the meta page persisted before the data pages it references can
        // corrupt the database. The writer force-syncs about once per
        // second, which bounds the loss window but not the ordering risk.
        // Warn loudly so the operator weighs it against the throughput.
        if self.database.disabled_fsync {
            log::warn!(
                "database.disabled_fsync is enabled: commits skip the fsync, so a power \
                 loss or OS crash can lose acknowledged writes and can corrupt the \
                 database; the writer only force-syncs about once per second. Keep the \
                 default (false) unless you have a backup and accept the risk"
            );
        }

        // NIP toggles: `enabled_nips` wins silently; surface the ambiguity.
        if !self.relay.enabled_nips.is_empty() && !self.relay.disabled_nips.is_empty() {
            log::warn!(
                "relay.enabled_nips and relay.disabled_nips are both set; enabled_nips wins"
            );
        }
        // Typo guard: an unknown NIP id is ignored with a warning (not a
        // hard error, so a future NIP number in a shared config file never
        // prevents startup on this version). Note this means a typo like
        // `enabled_nips = [500]` yields an empty advertisement plus the
        // warning — check the log if NIPs go missing unexpectedly.
        for nip in self
            .relay
            .enabled_nips
            .iter()
            .chain(self.relay.disabled_nips.iter())
        {
            if !RELAY_NIPS.contains(nip) {
                log::warn!(
                    "relay.enabled_nips/disabled_nips contains unknown NIP-{nip}; it is ignored"
                );
            }
        }

        // `require_auth` only takes effect when NIP-42 is enabled (the
        // AUTH message is the only way to authenticate); silently ignoring
        // it would leave a supposedly auth-required relay wide open.
        if self.relay.require_auth && !self.nip_enabled(42) {
            return Err(config_err(
                "relay.require_auth requires NIP-42 to be enabled (add 42 to relay.enabled_nips or remove 42 from relay.disabled_nips)",
            ));
        }
        // `enabled_nip78_auth` has the same footgun: with NIP-42 disabled nobody
        // can authenticate, so every kind 78/30078 event would be rejected
        // at publish and never served.
        if self.relay.enabled_nip78_auth && !self.nip_enabled(42) {
            return Err(config_err(
                "relay.enabled_nip78_auth requires NIP-42 to be enabled (add 42 to relay.enabled_nips or remove 42 from relay.disabled_nips)",
            ));
        }
        if self.relay.enabled_nip78_auth && !self.nip_enabled(78) {
            log::warn!(
                "relay.enabled_nip78_auth is set but NIP-78 is not enabled; the AUTH gate is inactive"
            );
        }
        // Without NIP-42 nobody can authenticate, so kind 1059 gift wraps
        // lose their recipient-only gate (`giftwrap_restricted` follows the
        // NIP-42 toggle) and are served publicly — unlike `require_auth`
        // and `enabled_nip78_auth` above this cannot be a startup error
        // (an open relay without AUTH is a legitimate configuration), but
        // the operator must know the privacy consequence.
        if !self.nip_enabled(42) {
            log::warn!(
                "NIP-42 is disabled: gift wraps (kind 1059) are served to anyone; enable NIP-42 to restrict them to their recipients"
            );
        }
        // Same footgun, one surface over. NIP-43 requires the NIP-70 `-`
        // tag on leave requests (28936), and NIP-70 accepts a protected
        // event only from its author's own NIP-42 authentication. With
        // NIP-42 disabled every client is anonymous, so leave requests are
        // rejected at intake: members cannot leave. The relay's own
        // relay-signed metadata (13534/33534) is unaffected — it also
        // carries the tag by spec, but the read gate exempts the relay's
        // own advertisement (`nip70::hidden_from_anonymous`), so it stays
        // publicly readable. A startup error would over-reach (an open
        // relay without AUTH is legal); the operator needs the consequence
        // named.
        if self.nip_enabled(43) && !self.nip_enabled(42) {
            log::warn!(
                "NIP-42 is disabled: NIP-43 leave requests (28936) are rejected because \
                 protected events need the author's AUTH; the relay's own membership \
                 metadata (13534/33534) stays publicly readable"
            );
        }
        // Limits must be usable (zero would disable core functionality or
        // make the queue fail fast on the first request, or — for content
        // and tag caps — reject every EVENT and make the relay look dead).
        let l = &self.limits;
        let nonzero = [
            ("limits.max_connections", l.max_connections),
            ("limits.max_ws_message_bytes", l.max_ws_message_bytes),
            ("limits.max_filters", l.max_filters),
            ("limits.max_subscriptions", l.max_subscriptions),
            ("limits.max_limit", l.max_limit),
            ("limits.max_count", l.max_count),
            ("limits.max_neg_items", l.max_neg_items),
            ("limits.max_sub_bytes", l.max_sub_bytes),
            ("limits.max_api_concurrent", l.max_api_concurrent),
            ("limits.max_api_queue_msgs", l.max_api_queue_msgs),
            ("limits.live_buffer", l.live_buffer),
            ("limits.live_batch_size", l.live_batch_size),
            // `limits.max_out_queue_bytes` is intentionally absent: 0 means
            // "unlimited" at runtime (the queue cap checks `> 0`) and in the
            // docs, so it is a valid configuration.
            ("limits.max_content_bytes", l.max_content_bytes),
            ("limits.max_tags", l.max_tags),
            ("limits.max_tag_value_bytes", l.max_tag_value_bytes),
            ("limits.max_sub_id_len", l.max_sub_id_len),
            ("rpc.max_admin_body_bytes", self.rpc.max_admin_body_bytes),
            // A zero here means "unlimited" in the group store, which turns
            // an attacker's group-id churn into unbounded memory: reject it
            // (the cap is the protection, not an optional nicety).
            ("relay.max_groups", self.relay.max_groups),
        ];
        let db_nonzero = [
            ("database.db_buffer_size", self.database.db_buffer_size),
            ("database.reader_threads", self.database.reader_threads),
            (
                "database.max_indexed_words",
                self.database.max_indexed_words,
            ),
            (
                "database.max_db_queue_msgs",
                self.database.max_db_queue_msgs,
            ),
            (
                "database.max_db_queue_events",
                self.database.max_db_queue_events,
            ),
        ];
        if self.limits.socket_recv_buffer_kb > 4096 {
            return Err(config_err(
                "limits.socket_recv_buffer_kb must be at most 4096",
            ));
        }
        if self.limits.socket_send_buffer_kb > 4096 {
            return Err(config_err(
                "limits.socket_send_buffer_kb must be at most 4096",
            ));
        }
        if self.limits.max_created_at_future_secs > MAX_CREATED_AT_FUTURE_SECS {
            // Legacy configurations may carry a larger tolerance. Clamp the
            // enforced value instead of refusing to start (a value at
            // u64::MAX would let the NIP-77 infinity sentinel be stored).
            log::warn!(
                "limits.max_created_at_future_secs = {} exceeds the supported \
                 {MAX_CREATED_AT_FUTURE_SECS} (7 days); clamping the enforced \
                 window",
                self.limits.max_created_at_future_secs
            );
        }
        if !(1..=64).contains(&self.database.reader_threads) {
            return Err(config_err(
                "database.reader_threads must be between 1 and 64",
            ));
        }
        for (name, value) in db_nonzero {
            if value == 0 {
                return Err(config_err(format!("{name} must be at least 1 (got 0)")));
            }
        }
        for (name, value) in nonzero {
            if value == 0 {
                return Err(config_err(format!("{name} must be at least 1 (got 0)")));
            }
        }
        // The WebSocket stack asserts `max_write_buffer_size >
        // write_buffer_size` on every upgrade, so a `db_buffer_size` at or
        // above the bound derived from the message/negentropy limits would
        // panic every WebSocket upgrade (the process survives; every
        // connection dies).
        let ws_write_bound = self.ws_max_write_buffer_bytes();
        if self.database.db_buffer_size >= ws_write_bound {
            return Err(config_err(format!(
                "database.db_buffer_size = {} must be smaller than the WebSocket write-buffer \
                 bound ({ws_write_bound}); lower database.db_buffer_size or raise \
                 limits.max_ws_message_bytes / limits.max_neg_items",
                self.database.db_buffer_size
            )));
        }
        // A live buffer this large is certainly a typo (bytes for events,
        // etc.): the bounded channel would hold that many queued events,
        // and above tokio's semaphore permit ceiling (`usize::MAX >> 3`)
        // its constructor panics at startup, so `check` must reject the
        // value before the relay does.
        if self.limits.live_buffer > Self::LIVE_BUFFER_CEILING {
            return Err(config_err(format!(
                "limits.live_buffer = {} exceeds the hard ceiling of {}; lower it (the live \
                 queue would hold that many events, and a larger value panics the channel at \
                 startup)",
                self.limits.live_buffer,
                Self::LIVE_BUFFER_CEILING
            )));
        }

        // NIP-42 AUTH relay-tag, NIP-62 vanish and NIP-86 NIP-98 admin auth
        // all compare client URLs against `relay_identity()`. With an empty
        // `public_url` that identity is `server.host:server.port`; a
        // wildcard or loopback bind (0.0.0.0, ::, 127.0.0.1) never matches a
        // client's real hostname, silently breaking all three. Warn loudly.
        if self.relay.public_url.trim().is_empty() {
            let host = self.server.host.trim();
            if matches!(host, "0.0.0.0" | "::" | "127.0.0.1" | "::1" | "localhost") {
                log::warn!(
                    "relay.public_url is empty and server.host is {host:?}: NIP-42 AUTH, \
                     NIP-62 vanish and NIP-86 NIP-98 auth will not match client URLs; \
                     set relay.public_url to the public wss:// address"
                );
            }
        } else if !self.relay.public_url.contains("://") {
            log::warn!(
                "relay.public_url {0:?} has no scheme (wss:///ws://); set it to the public \
                 wss:// address or NIP-42/62/98 URL matching may fail",
                self.relay.public_url
            );
        }

        // Paths must be non-empty: an empty database path would silently open
        // the LMDB environment inside the config file's directory.
        if self.database.path.as_os_str().is_empty() {
            return Err(config_err("database.path must not be empty"));
        }
        if self.daemon.pid_file.as_os_str().is_empty()
            || self.daemon.log_file.as_os_str().is_empty()
            || self.daemon.stats_file.as_os_str().is_empty()
        {
            return Err(config_err(
                "daemon.pid_file, daemon.log_file and daemon.stats_file must not be empty",
            ));
        }
        // `stats_interval_secs = 0` used to be silently clamped to 1 by the
        // stats writer; reject it instead so the configured value and the
        // actual write cadence can never disagree (the staleness check of
        // `nostrfy stats` derives its threshold from this value).
        if self.daemon.stats_interval_secs == 0 {
            return Err(config_err(
                "daemon.stats_interval_secs must be at least 1 (got 0)",
            ));
        }
        // The rotation keeps up to `max_log_files` backups and each
        // rotation shifts them up while holding the logger mutex, so an
        // absurd value turns every rotation into a long rename/stat walk.
        // 0 would disable backups entirely (a single oversized file), which
        // `max_log_size_bytes = 0` already expresses for "no rotation".
        if !(1..=1000).contains(&self.daemon.max_log_files) {
            return Err(config_err(
                "daemon.max_log_files must be between 1 and 1000",
            ));
        }

        // A zero interval would panic the tokio ticker (`interval` panics
        // on zero): reject it like the other interval settings instead of
        // clamping, so the configured value is the actual cadence.
        if self.relay.livekit_participants_interval_secs == 0 {
            return Err(config_err(
                "relay.livekit_participants_interval_secs must be at least 1 (got 0)",
            ));
        }
        // LiveKit configuration must be complete when enabled (fail-closed
        // at runtime: capability is unadvertised and minting 404s — but a
        // typo'd URL would silently disable AV, so warn loudly here).
        if !self.relay.livekit_url.trim().is_empty()
            && (self.relay.livekit_api_key.trim().is_empty()
                || self.relay.livekit_api_secret.trim().is_empty())
        {
            log::warn!(
                "relay.livekit_url is set but livekit_api_key/livekit_api_secret are empty: \
                 LiveKit rooms are disabled (capability unadvertised, tokens 404)"
            );
        }
        if !self.relay.livekit_url.trim().is_empty() {
            let url = self.relay.livekit_url.trim().to_ascii_lowercase();
            // The roomAdmin JWT travels as a bearer token on the Room
            // Service API. Plain ws:// is only acceptable for a local
            // LiveKit on loopback; a non-loopback relay must use wss://.
            let loopback_ws = url
                .strip_prefix("ws://")
                .is_some_and(|rest| is_loopback_http_endpoint(&format!("http://{rest}")));
            if !url.starts_with("wss://") && !loopback_ws {
                return Err(config_err(
                    "relay.livekit_url must use wss:// (plain ws:// is only allowed for \
                     loopback hosts); the room admin token travels in a bearer header",
                ));
            }
        }

        // Absurdly large bounds are almost always typos, and they
        // silently disable the memory protection the bound exists for
        // (e.g. a gigabyte `max_ws_message_bytes` lets one client pin a
        // gigabyte). Warn instead of rejecting: an operator may still mean
        // it, but then it is a conscious choice in the log.
        let l = &self.limits;
        for (name, value, sane) in [
            (
                "limits.max_ws_message_bytes",
                l.max_ws_message_bytes,
                64 << 20,
            ),
            ("limits.max_sub_bytes", l.max_sub_bytes, 64 << 20),
            ("limits.max_limit", l.max_limit, 100_000),
            // A million queued live events is already far past any real
            // fan-out burst (the hard ceiling above is 10 million).
            ("limits.live_buffer", l.live_buffer, 1_000_000),
            // NIP-77 holds the whole sync window in memory; a very large
            // cap makes one NEG-OPEN an out-of-memory trigger.
            ("limits.max_neg_items", l.max_neg_items, 1_000_000),
            ("limits.max_api_fetch", l.max_api_fetch, 100_000),
            (
                "blossom.max_upload_bytes",
                self.blossom.max_upload_bytes,
                1024 << 20,
            ),
            // The REQ byte budget is intentionally allowed to be large
            // (paged responses drain through the outgoing queue); only an
            // absurd value is worth a warning.
            (
                "limits.max_req_response_bytes",
                l.max_req_response_bytes as usize,
                512 << 20,
            ),
        ] {
            if value > sane {
                log::warn!(
                    "config.{name} = {value} is extraordinarily large; memory \
                     protection is effectively disabled"
                );
            }
        }
        // Hard ceilings for clear mistakes: a value above these bounds can
        // only be a typo (the units were mistaken, e.g. bytes for records)
        // and would let one request exhaust memory. `0` keeps its documented
        // "disabled" meaning where it has one.
        for (name, value, ceiling) in [
            ("limits.max_neg_items", l.max_neg_items, 10_000_000usize),
            (
                "limits.max_req_response_bytes",
                usize::try_from(l.max_req_response_bytes).unwrap_or(usize::MAX),
                2usize << 30,
            ),
        ] {
            if value > ceiling {
                return Err(config_err(format!(
                    "config.{name} = {value} exceeds the hard ceiling of {ceiling}; lower it \
                     (memory protection is otherwise effectively disabled)"
                )));
            }
        }
        // The byte cap is the only bound that accounts for maximum-size
        // queued messages; a huge value (or 0, which disables it) leaves the
        // count caps in charge of a queue that can be gigabytes tall.
        if self.database.max_db_queue_bytes == 0 || self.database.max_db_queue_bytes > 4 << 30 {
            log::warn!(
                "config.database.max_db_queue_bytes = {} disables (or barely limits) the \
                 queued-memory protection; the count caps alone allow a queue of \
                 maximum-size messages to exhaust memory",
                self.database.max_db_queue_bytes
            );
        }
        // The API's fetch window (`hard_cap = min(offset + limit + 1,
        // max_api_fetch)`) makes `max_api_fetch` the real ceiling on how
        // deep pagination can go: a value at or below `max_api_offset`
        // rejects requests the offset ceiling advertises as valid, and one
        // at or below `max_api_limit` rejects even an offset-0 request at
        // the maximum limit. Both are warned about together (not rejected:
        // an operator may deliberately serve a narrower window than
        // `max_api_offset` allows) so the pair stays coherent — the default
        // is `max_api_offset + max_api_limit + 1`.
        if l.max_api_fetch > 0
            && ((l.max_api_limit > 0 && l.max_api_fetch <= l.max_api_limit)
                || (l.max_api_offset > 0 && l.max_api_fetch <= l.max_api_offset))
        {
            log::warn!(
                "config.limits.max_api_fetch ({}) does not cover limits.max_api_offset ({}) + \
                 limits.max_api_limit ({}): /api/v1 requests near the offset ceiling will be \
                 rejected as over the fetch window; set max_api_fetch to at least \
                 max_api_offset + max_api_limit + 1",
                l.max_api_fetch,
                l.max_api_offset,
                l.max_api_limit
            );
        }
        // A very high PoW requirement makes every event infeasible to mine;
        // warn instead of silently disabling writes.
        if self.relay.require_pow >= 64 {
            log::warn!(
                "config.relay.require_pow = {} is practically unmineable; new events will be \
                 rejected with 'pow: difficulty requirement not reached'",
                self.relay.require_pow
            );
        }

        // `require_auth` with `send_auth_challenge = false` is a total
        // lockout: the challenge is only ever sent on connect, so nobody can
        // authenticate and every REQ/EVENT/COUNT is refused.
        if self.relay.require_auth && !self.relay.send_auth_challenge {
            log::warn!(
                "relay.require_auth is true but relay.send_auth_challenge is false: the \
                 AUTH challenge is never sent, so no client can authenticate and all \
                 REQ/EVENT/COUNT messages will be refused"
            );
        }
        // The NIP-78 gate has the same dependency but only for kinds
        // 78/30078: without a challenge, the owner can never authenticate, so
        // the feature is silently unpublishable while the rest works.
        if self.nip_enabled(78)
            && self.relay.enabled_nip78_auth
            && self.nip_enabled(42)
            && !self.relay.send_auth_challenge
            && !self.relay.require_auth
        {
            log::warn!(
                "relay.send_auth_challenge is false while relay.enabled_nip78_auth is true: \
                 kind 78/30078 events require AUTH, but no challenge is ever sent, so they \
                 cannot be published until AUTH is sent or enabled_nip78_auth is disabled"
            );
        }

        // NIP-29: the group metadata/members/admins snapshots (39000-39005)
        // are relay-signed and are only generated when the relay has a key.
        // Without one, clients get no 39001/39002 at group creation.
        if self.nip_enabled(29) && self.relay.private_key.trim().is_empty() {
            log::warn!(
                "relay.private_key is empty while NIP-29 is enabled: the relay cannot sign \
                 group metadata (39000-39005), so 39001 (admins) / 39002 (members) snapshots \
                 are not generated at group creation; run 'nostrfy genkey' to set a key"
            );
        }

        // Command events: the admin pubkey (`relay.pubkey`) issues them and
        // `relay.private_key` signs the replies; warn when either is missing.
        if self.relay.enabled_command_events {
            if self.relay.pubkey.trim().is_empty() {
                log::warn!(
                    "relay.enabled_command_events is true but relay.pubkey is empty: no \
                     kind:1 command events can be recognized; set relay.pubkey to the \
                     admin pubkey"
                );
            }
            if self.relay.private_key.trim().is_empty() {
                log::warn!(
                    "relay.enabled_command_events is true but relay.private_key is empty: \
                     the kind:1111 replies cannot be signed; run 'nostrfy genkey' to set a key"
                );
            }
        }

        // Blossom file server: the storage backend must be known, and S3
        // storage needs its credentials. The backend value and the upload
        // size bounds are validated even while the feature is disabled
        // (`host == ""`) so a latent typo does not surface only when the
        // operator later enables the host via SIGHUP (when the reload
        // would be rejected and the old config kept).
        let b = &self.blossom;
        if !["local", "s3"].contains(&b.storage.as_str()) {
            return Err(config_err(format!(
                "blossom.storage must be \"local\" or \"s3\", got {:?}",
                b.storage
            )));
        }
        if b.max_upload_bytes == 0 {
            return Err(config_err("blossom.max_upload_bytes must be at least 1"));
        }
        if b.brotli && b.brotli_max_bytes == 0 {
            return Err(config_err("blossom.brotli_max_bytes must be at least 1"));
        }
        if b.brotli_max_bytes > 64 * 1024 * 1024 {
            return Err(config_err(
                "blossom.brotli_max_bytes must be at most 67108864 (64 MiB)",
            ));
        }
        // The upload budget semaphore grants one permit per byte and a
        // request takes `max_upload_bytes` of them: above `u32::MAX` the
        // per-request acquisition is clamped, so the configured
        // concurrency limit (4 uploads) would no longer hold.
        if b.max_upload_bytes > u32::MAX as usize {
            return Err(config_err(
                "blossom.max_upload_bytes must not exceed 4294967295",
            ));
        }
        if !b.host.trim().is_empty() {
            match b.storage.as_str() {
                "local" => {
                    if b.local_path.as_os_str().is_empty() {
                        return Err(config_err("blossom.local_path must not be empty"));
                    }
                }
                "s3" if b.s3_endpoint.trim().is_empty()
                    || b.s3_bucket.trim().is_empty()
                    || b.s3_access_key.trim().is_empty()
                    || b.s3_secret_key.trim().is_empty() =>
                {
                    return Err(config_err(
                        "blossom.storage = \"s3\" requires s3_endpoint, s3_bucket, \
                         s3_access_key and s3_secret_key",
                    ));
                }
                // R2-style endpoints accept an empty region (`auto`), but an
                // AWS-style endpoint with no region signs an invalid scope
                // and fails every request at runtime — catch the typo here.
                "s3" if b.s3_region.trim().is_empty()
                    && !b.s3_endpoint.contains("r2.cloudflarestorage.com") =>
                {
                    return Err(config_err(
                        "blossom.s3_region must not be empty for non-R2 S3 endpoints",
                    ));
                }
                // Unreachable: validated above even when disabled.
                _ => {}
            }
            // SigV4 puts the credentials in every request: sending them over
            // plaintext exposes them to any network observer. Loopback is
            // exempt so a local MinIO can still be used for testing.
            if b.storage == "s3" {
                let endpoint = b.s3_endpoint.trim().to_ascii_lowercase();
                if !endpoint.starts_with("https://") && !is_loopback_http_endpoint(&endpoint) {
                    return Err(config_err(format!(
                        "blossom.s3_endpoint must use https:// (plain http is only allowed \
                         for loopback hosts); got {:?}",
                        b.s3_endpoint
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Whether an S3 endpoint URL is plain HTTP to a loopback host (the only
/// case where SigV4 credentials may travel unencrypted): the host must
/// match exactly, so a prefix match like `http://127.0.0.1.evil.com`
/// is rejected — otherwise the secret would be sent in cleartext
/// off-host. The input is expected trimmed and lowercased already.
fn is_loopback_http_endpoint(endpoint: &str) -> bool {
    let Some(rest) = endpoint.strip_prefix("http://") else {
        return false;
    };
    // The authority ends at the first path/query/fragment delimiter.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    // Userinfo is never part of a loopback host. `http://127.0.0.1:9000@evil.example`
    // has the loopback-looking text as its userinfo and `evil.example` as
    // the actual host, so accepting it would send SigV4 credentials in
    // cleartext off-host.
    if authority.contains('@') {
        return false;
    }
    // Strip an optional `:port` (IPv6 literals keep their brackets here).
    // Anything else after the bracket is malformed: fail closed instead
    // of treating a broken authority as loopback.
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        host
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Whether a bare hostname contains a `:` outside IPv6 brackets (i.e. a
/// port). `[::1]` is fine; `media.example.com:8080`, the unbracketed `::1`
/// (the host-split matching brackets IPv6 literals, so the unbracketed
/// form could never match a Host header), and a bracketed literal with a
/// port (`[::1]:8080`, which normalizes to an unmatchable host) are not.
fn bare_host_has_port(host: &str) -> bool {
    let host = host.trim();
    if let Some(rest) = host.strip_prefix('[') {
        // Bracketed IPv6 literal: only a `:` after the closing bracket is
        // a port (`[::1]` itself just contains the literal's colons).
        match rest.split_once(']') {
            Some((_, tail)) => !tail.is_empty(),
            // Unbalanced bracket: other checks reject it; fail closed here.
            None => host.contains(':'),
        }
    } else {
        host.contains(':')
    }
}

/// Whether a string is a 64-hex pubkey or a parseable `npub1...`.
/// Shared with the CLI (`nostrfy blossom allow/deny`).
pub(crate) fn is_pubkey_or_npub(value: &str) -> bool {
    normalize_pubkey(value).is_some()
}

/// Lowercase hex for a 64-hex pubkey or an `npub1...`; `None` otherwise.
/// Shared by config validation and the grant seed so an npub/uppercase key
/// cannot sit in the map as a silently inert entry.
fn normalize_pubkey(value: &str) -> Option<String> {
    if value.len() == 64 && hex::decode(value).is_ok_and(|b| b.len() == 32) {
        return Some(value.to_ascii_lowercase());
    }
    if value.starts_with("npub1")
        && let Ok(crate::nips::nip19::Nip19Entity::Pubkey(bytes)) =
            crate::nips::nip19::parse_nip19(value)
    {
        return Some(hex::encode(bytes));
    }
    None
}

// The pubkey allow/deny lists are runtime state managed via
// `nostrfy relay allow/deny` and NIP-86, persisted in the relay database
// (LMDB) — not in the config file (see `restrict_relay`). The fields stay
// in this struct for the in-memory checks but are excluded from both the
// TOML `[access]` section and the persisted JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessControl {
    /// (pubkey, reason) pairs; the reason is reported by NIP-86
    /// `listbannedpubkeys`. Persisted in LMDB under `relay_pubkeys`.
    #[serde(skip)]
    pub blocked_pubkeys: Vec<(String, String)>,
    #[serde(skip)]
    pub allowed_pubkeys: Vec<(String, String)>,
    pub blocked_kinds: Vec<u64>,
    pub allowed_kinds: Vec<u64>,
    /// (ip, reason) pairs, reported by NIP-86 `listblockedips`. The parsed
    /// lookup set is maintained internally, so the per-request check never
    /// re-parses the list (see [`BlockedIps`]).
    pub blocked_ips: BlockedIps,
    /// When true, only the pubkeys on the allow list (`nostrfy relay allow`)
    /// may publish. When false (default), everyone except the denied
    /// pubkeys may publish.
    pub restrict_relay: bool,
    /// NIP-86 method grants (NIP-86 PR #2439): pubkey (lowercase hex) →
    /// method names the pubkey may call. Only consulted for non-admin
    /// identities; the admin pubkey and the management token bypass it.
    /// Persisted in LMDB with the rest of the access state; absent in old
    /// snapshots (serde default) means no grants.
    pub method_grants: std::collections::BTreeMap<String, Vec<String>>,
}

/// The runtime blocked-IP list: the persisted `(ip, reason)` entries plus a
/// pre-parsed, normalized lookup set. Every HTTP request and every
/// WebSocket connection checks this list, so re-parsing every entry on each
/// check would be O(n) per request once NIP-86 `blockip` has grown the
/// list. The set is rebuilt on every deserialization (config file and the
/// persisted snapshot alike) and kept in sync by [`Self::push`] and
/// [`Self::remove`]; the entries remain the source of truth for
/// persistence and `listblockedips`. The serialized wire format is
/// unchanged (a sequence of `(ip, reason)` pairs, with the legacy
/// plain-string entries accepted on read).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockedIps {
    entries: Vec<(String, String)>,
    parsed: std::collections::HashSet<std::net::IpAddr>,
}

impl BlockedIps {
    /// The parsed, normalized addresses of `entries`.
    fn parse_entries(entries: &[(String, String)]) -> std::collections::HashSet<std::net::IpAddr> {
        entries
            .iter()
            .filter_map(|(entry, _)| entry.parse::<std::net::IpAddr>().ok())
            .map(crate::util::normalize_ip)
            .collect()
    }

    /// Whether `peer` — in any spelling of the same address — is blocked.
    pub fn blocks(&self, peer: std::net::IpAddr) -> bool {
        self.parsed.contains(&crate::util::normalize_ip(peer))
    }

    /// Adds an entry unless the address (in any spelling) is already
    /// blocked. Entries that do not parse as IP addresses are ignored: the
    /// config validation and the NIP-86 methods reject them earlier, and a
    /// runtime entry that cannot be checked must not enter the list.
    pub fn push(&mut self, entry: String, reason: String) {
        let Ok(ip) = entry.parse::<std::net::IpAddr>() else {
            return;
        };
        if self.parsed.insert(crate::util::normalize_ip(ip)) {
            self.entries.push((entry, reason));
        }
    }

    /// Replaces the reason of the entry for `ip` (already normalized),
    /// whatever spelling it was stored with. A re-registration with a new
    /// reason must not silently keep the old one.
    pub fn set_reason(&mut self, ip: std::net::IpAddr, reason: String) {
        let ip = crate::util::normalize_ip(ip);
        for (entry, existing) in &mut self.entries {
            if entry
                .parse::<std::net::IpAddr>()
                .map(crate::util::normalize_ip)
                .is_ok_and(|parsed| parsed == ip)
            {
                *existing = reason;
                return;
            }
        }
    }

    /// Removes every entry that refers to `ip` (already normalized),
    /// whatever spelling it was stored with.
    pub fn remove(&mut self, ip: std::net::IpAddr) {
        self.entries.retain(|(entry, _)| {
            entry
                .parse::<std::net::IpAddr>()
                .map(crate::util::normalize_ip)
                .map(|b| b != ip)
                .unwrap_or(true)
        });
        self.parsed.remove(&ip);
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (String, String)> {
        self.entries.iter()
    }

    /// The persisted entries, in insertion order (`listblockedips` and the
    /// config validation read them).
    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }
}

impl From<Vec<(String, String)>> for BlockedIps {
    fn from(entries: Vec<(String, String)>) -> Self {
        let parsed = Self::parse_entries(&entries);
        Self { entries, parsed }
    }
}

impl serde::Serialize for BlockedIps {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.entries.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for BlockedIps {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        de_access_entries(deserializer).map(Self::from)
    }
}

/// One daemon-side access-control mutation, recorded for write-through
/// persistence (see `Relay::persist_access`). The daemon applies it to
/// memory immediately (live enforcement) and queues it; the persist drains
/// the queue onto a freshly reloaded persisted state, so a concurrent CLI
/// write is merged instead of overwritten — and a SIGHUP reload replays
/// unpersisted ops instead of dropping them. Every op is idempotent, so
/// replaying after a failed persist (or on reload) is safe. Same-entry
/// conflicts resolve daemon-wins: the operator just acted, and the other
/// console observes the result on its next read.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum AccessOp {
    BanPubkey {
        pubkey: String,
        reason: String,
        /// NIP-86 matches case-insensitively, command events exactly;
        /// the replay honors the origin so both keep their semantics.
        insensitive: bool,
    },
    UnbanPubkey {
        pubkey: String,
        insensitive: bool,
    },
    AllowPubkey {
        pubkey: String,
        reason: String,
        insensitive: bool,
    },
    UnallowPubkey {
        pubkey: String,
        insensitive: bool,
    },
    DenyKind {
        kind: u64,
    },
    UndenyKind {
        kind: u64,
    },
    AllowKind {
        kind: u64,
    },
    UnallowKind {
        kind: u64,
    },
    BlockIp {
        ip: std::net::IpAddr,
        reason: String,
    },
    UnblockIp {
        ip: std::net::IpAddr,
    },
    GrantMethod {
        pubkey: String,
        method: String,
    },
    UngrantMethod {
        pubkey: String,
        method: String,
    },
}

/// Applies one [`AccessOp`] to an access state. Mirrors the NIP-86 and/// command-event mutation code exactly (including which list wins on a
/// compound change), so the in-memory apply and the persist-time replay
/// cannot diverge.
pub fn apply_access_op(state: &mut AccessControl, op: &AccessOp) {
    fn pubkey_eq(insensitive: bool, entry: &str, pubkey: &str) -> bool {
        if insensitive {
            entry.eq_ignore_ascii_case(pubkey)
        } else {
            entry == pubkey
        }
    }
    match op {
        AccessOp::BanPubkey {
            pubkey,
            reason,
            insensitive,
        } => {
            // NIP-86: a ban removes the pubkey from the allow list
            // (mirrors `AllowPubkey` un-banning below, and `DenyKind`
            // un-allowing): otherwise an unban would silently restore
            // publishing rights on a `restrict_relay` relay.
            state
                .allowed_pubkeys
                .retain(|(p, _)| !pubkey_eq(*insensitive, p, pubkey));
            if let Some(entry) = state
                .blocked_pubkeys
                .iter_mut()
                .find(|(p, _)| pubkey_eq(*insensitive, p, pubkey))
            {
                entry.1 = reason.clone();
            } else {
                state.blocked_pubkeys.push((pubkey.clone(), reason.clone()));
            }
        }
        AccessOp::UnbanPubkey {
            pubkey,
            insensitive,
        } => {
            state
                .blocked_pubkeys
                .retain(|(p, _)| !pubkey_eq(*insensitive, p, pubkey));
        }
        AccessOp::AllowPubkey {
            pubkey,
            reason,
            insensitive,
        } => {
            // Allowing also un-bans, so a ban can be reverted.
            state
                .blocked_pubkeys
                .retain(|(p, _)| !pubkey_eq(*insensitive, p, pubkey));
            if let Some(entry) = state
                .allowed_pubkeys
                .iter_mut()
                .find(|(p, _)| pubkey_eq(*insensitive, p, pubkey))
            {
                // Re-allowing an existing entry updates its reason, matching
                // `BanPubkey`; silently keeping the old reason made a
                // re-registration with a new reason look applied.
                entry.1 = reason.clone();
            } else {
                state.allowed_pubkeys.push((pubkey.clone(), reason.clone()));
            }
        }
        AccessOp::UnallowPubkey {
            pubkey,
            insensitive,
        } => {
            state
                .allowed_pubkeys
                .retain(|(p, _)| !pubkey_eq(*insensitive, p, pubkey));
        }
        AccessOp::DenyKind { kind } => {
            if !state.blocked_kinds.contains(kind) {
                state.blocked_kinds.push(*kind);
            }
            // A blocked kind must never be listed as allowed.
            state.allowed_kinds.retain(|k| k != kind);
        }
        AccessOp::UndenyKind { kind } => {
            state.blocked_kinds.retain(|k| k != kind);
        }
        AccessOp::AllowKind { kind } => {
            if !state.allowed_kinds.contains(kind) {
                state.allowed_kinds.push(*kind);
            }
        }
        AccessOp::UnallowKind { kind } => {
            state.allowed_kinds.retain(|k| k != kind);
        }
        AccessOp::BlockIp { ip, reason } => {
            if state.is_ip_blocked(*ip) {
                state.blocked_ips.set_reason(*ip, reason.clone());
            } else {
                state.blocked_ips.push(ip.to_string(), reason.clone());
            }
        }
        AccessOp::UnblockIp { ip } => {
            state.blocked_ips.remove(*ip);
        }
        AccessOp::GrantMethod { pubkey, method } => {
            // Stored lowercase (like the pubkey lists); the grant check
            // compares case-insensitively, so a mixed-case replay and the
            // live mutation converge on the same entry.
            let pubkey = pubkey.to_ascii_lowercase();
            let methods = state.method_grants.entry(pubkey).or_default();
            if !methods.iter().any(|m| m == method) {
                methods.push(method.clone());
            }
        }
        AccessOp::UngrantMethod { pubkey, method } => {
            if let Some(methods) = state
                .method_grants
                .iter_mut()
                .find(|(entry, _)| entry.eq_ignore_ascii_case(pubkey))
                .map(|(_, methods)| methods)
            {
                methods.retain(|m| m != method);
            }
            state.method_grants.retain(|_, methods| !methods.is_empty());
        }
    }
}

/// Turns a config-seeded access state into op-log entries, so the first
/// write-through persist replays (and therefore keeps) the seed instead
/// of overwriting it with the empty database state. Only used when the
/// persisted blob is missing (the very first run); a loaded state needs
/// no ops because memory already matches the database.
pub fn access_seed_ops(seed: &AccessControl) -> Vec<AccessOp> {
    let mut ops = Vec::new();
    for (pubkey, reason) in &seed.blocked_pubkeys {
        ops.push(AccessOp::BanPubkey {
            pubkey: pubkey.clone(),
            reason: reason.clone(),
            insensitive: true,
        });
    }
    for (pubkey, reason) in &seed.allowed_pubkeys {
        ops.push(AccessOp::AllowPubkey {
            pubkey: pubkey.clone(),
            reason: reason.clone(),
            insensitive: true,
        });
    }
    for kind in &seed.blocked_kinds {
        ops.push(AccessOp::DenyKind { kind: *kind });
    }
    for kind in &seed.allowed_kinds {
        ops.push(AccessOp::AllowKind { kind: *kind });
    }
    for (entry, reason) in seed.blocked_ips.entries() {
        if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
            ops.push(AccessOp::BlockIp {
                ip: crate::util::normalize_ip(ip),
                reason: reason.clone(),
            });
        }
    }
    for (pubkey, methods) in &seed.method_grants {
        for method in methods {
            // Validation warns about these; never seed an admin-only method
            // as a grant (the RPC gate also refuses it at call time).
            if !crate::nips::nip86::GRANTABLE_METHODS.contains(&method.as_str()) {
                continue;
            }
            ops.push(AccessOp::GrantMethod {
                pubkey: pubkey.clone(),
                method: method.clone(),
            });
        }
    }
    ops
}

/// Deserializes an access list that accepts both the current format —
/// `[["pubkey", "reason"], ...]` — and the legacy format — `["pubkey", ...]`
/// (plain strings). The persisted JSON and the TOML `[access]` section both
/// go through this, so upgrading never fails to read the old data: the
/// legacy entries simply get an empty reason.
fn de_access_entries<'de, D>(de: D) -> std::result::Result<Vec<(String, String)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items: Vec<serde_json::Value> = serde::Deserialize::deserialize(de)?;
    items
        .into_iter()
        .map(|v| match v {
            serde_json::Value::String(s) => Ok((s, String::new())),
            serde_json::Value::Array(a) if a.len() >= 2 && a[0].is_string() && a[1].is_string() => {
                Ok((
                    a[0].as_str().unwrap().to_string(),
                    a[1].as_str().unwrap().to_string(),
                ))
            }
            other => Err(serde::de::Error::custom(format!(
                "invalid access list entry: {other}"
            ))),
        })
        .collect()
}

impl AccessControl {
    /// Rough heap size of the access state, for the database queue's byte
    /// cap (see `db::msg_bytes`). An estimate is enough: the cap only has
    /// to bound the queue.
    pub(crate) fn heap_bytes(&self) -> usize {
        let pubkeys = |list: &[(String, String)]| {
            list.iter()
                .map(|(pubkey, reason)| pubkey.len() + reason.len())
                .sum::<usize>()
        };
        let ips = self
            .blocked_ips
            .entries
            .iter()
            .map(|(ip, reason)| ip.len() + reason.len())
            .sum::<usize>();
        let grants = self
            .method_grants
            .iter()
            .map(|(pubkey, methods)| pubkey.len() + methods.iter().map(String::len).sum::<usize>())
            .sum::<usize>();
        pubkeys(&self.blocked_pubkeys)
            + pubkeys(&self.allowed_pubkeys)
            + self.blocked_kinds.len() * std::mem::size_of::<u64>()
            + self.allowed_kinds.len() * std::mem::size_of::<u64>()
            + ips
            + grants
    }

    pub fn allows_pubkey(&self, pubkey: &str) -> bool {
        // A denied pubkey is always rejected — even when restrict_relay
        // is off (the default: everyone else may publish). The comparison
        // is case-insensitive: entries arrive from operators (NIP-86, CLI,
        // command events) who may type uppercase hex, while events on the
        // wire carry lowercase — an exact compare would fail open on deny
        // and fail closed on allow.
        !self.blocks_pubkey(pubkey)
            && (!self.restrict_relay
                || self
                    .allowed_pubkeys
                    .iter()
                    .any(|(p, _)| p.eq_ignore_ascii_case(pubkey)))
    }

    /// Whether `pubkey` is denied outright. Separate from
    /// [`Self::allows_pubkey`] because a NIP-43 invite join bypasses the
    /// `restrict_relay` allow list (the invite code is the authorization)
    /// but must still be refused for a denied pubkey.
    pub fn blocks_pubkey(&self, pubkey: &str) -> bool {
        self.blocked_pubkeys
            .iter()
            .any(|(p, _)| p.eq_ignore_ascii_case(pubkey))
    }

    pub fn allows_kind(&self, kind: u64) -> bool {
        if self.blocked_kinds.contains(&kind) {
            return false;
        }
        self.allowed_kinds.is_empty() || self.allowed_kinds.contains(&kind)
    }

    /// Drops NIP-86 grants that `assignmethod` would refuse (admin-only or
    /// unknown methods): the config seed must not create an in-memory grant
    /// that the runtime gate refuses anyway. [`Config::validate`] warns
    /// about each dropped entry.
    pub(crate) fn retain_grantable_methods(&mut self) {
        // The config may spell a grantee as an npub or uppercase hex. The
        // runtime gate compares lowercase hex, so normalize here (validate
        // has already rejected malformed keys) and merge duplicates.
        let mut normalized: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for (pubkey, methods) in std::mem::take(&mut self.method_grants) {
            let Some(pubkey) = normalize_pubkey(&pubkey) else {
                log::warn!(
                    "access.method_grants: dropping invalid pubkey {pubkey:?}; use 64 hex                      characters or an npub1..."
                );
                continue;
            };
            let entry = normalized.entry(pubkey).or_default();
            for method in methods {
                if crate::nips::nip86::GRANTABLE_METHODS.contains(&method.as_str())
                    && !entry.iter().any(|m| m == &method)
                {
                    entry.push(method);
                }
            }
            if entry.is_empty() {
                normalized.retain(|_, methods| !methods.is_empty());
            }
        }
        self.method_grants = normalized;
    }

    /// Whether `pubkey` was granted `method` through NIP-86
    /// `assignmethod`. Compared case-insensitively: entries are stored
    /// lowercase (like the pubkey lists), while wire pubkeys may be
    /// uppercase hex.
    pub fn grants_method(&self, pubkey: &str, method: &str) -> bool {
        self.method_grants.iter().any(|(entry, methods)| {
            entry.eq_ignore_ascii_case(pubkey) && methods.iter().any(|m| m == method)
        })
    }

    /// Whether `peer` is on the blocked-IP list (normalized comparison).
    pub fn is_ip_blocked(&self, peer: std::net::IpAddr) -> bool {
        self.blocked_ips.blocks(peer)
    }
}

/// Escapes a string for a TOML basic string literal. The TOML spec requires
/// every control character (U+0000-U+0008, U+000A-U+001F, U+007F) to be
/// escaped; leaving one raw would make the written config file unparseable.
pub(crate) fn toml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Splits a table header line into `(name, is_array)`, honoring quoted
/// names so a `]` inside them is not mistaken for the closing bracket. The
/// remainder must be empty, whitespace or a comment.
fn parse_table_header(line: &str) -> Option<(&str, bool)> {
    let (inner, rest, is_array) = if let Some(rest) = line.strip_prefix("[[") {
        let end = find_closing(rest, "]]")?;
        (&rest[..end], &rest[end + 2..], true)
    } else {
        let rest = line.strip_prefix('[')?;
        let end = find_closing(rest, "]")?;
        (&rest[..end], &rest[end + 1..], false)
    };
    if !(rest.is_empty() || rest.starts_with([' ', '\t', '#'])) {
        return None;
    }
    Some((inner, is_array))
}

/// Finds the closing bracket sequence outside quoted segments.
fn find_closing(text: &str, close: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut index = 0;
    while index < text.len() {
        let ch = text[index..].chars().next()?;
        if let Some(open) = quote {
            if open == '"' && escaped {
                escaped = false;
            } else if open == '"' && ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if text[index..].starts_with(close) {
            return Some(index);
        }
        index += ch.len_utf8();
    }
    None
}

/// The section path of a header line, decoded the way TOML does: `[ relay ]`,
/// `["relay"]` and `["\u0072elay"]` all name `relay`, while `[relay.x]`
/// names `relay.x`.
fn header_name(inner: &str) -> String {
    let header = format!("[{inner}]");
    let Ok(toml::Value::Table(table)) = toml::from_str::<toml::Value>(&header) else {
        return inner.trim().to_string();
    };
    fn first_path(table: &toml::Table, prefix: Option<&str>) -> Option<String> {
        let (key, value) = table.iter().next()?;
        // An empty key is a real (empty) segment: `["".relay]` names the
        // path `.relay`, never `relay`.
        let path = match prefix {
            None => key.clone(),
            Some(prefix) => format!("{prefix}.{key}"),
        };
        match value {
            toml::Value::Table(inner) if !inner.is_empty() => first_path(inner, Some(&path)),
            _ => Some(path),
        }
    }
    first_path(&table, None).unwrap_or_else(|| inner.trim().to_string())
}

/// Whether a trimmed line starts a TOML table (`[name]`) or an array of
/// tables (`[[name]]`), optionally followed by whitespace or a comment.
fn is_table_header(line: &str) -> bool {
    parse_table_header(line).is_some()
}

/// Marks each line of `text` that is data rather than structure: a line
/// that STARTS inside a TOML multi-line string or a multi-line array
/// (`"""..."""` or `'''...'''`). A line-based editor must never treat the
/// content of such a string as structure: it may contain a line that looks
/// like a table header or an assignment. A line that merely *opens* a
/// multi-line string (`key = """...`) is not flagged: its structure before
/// the opener is real, and the caller extends the replacement over the
/// value's continuation lines.
fn non_structural_lines(text: &str) -> Vec<bool> {
    let mut flags = Vec::new();
    let mut multi: Option<char> = None;
    // Bracket depth outside strings/comments: a line inside a multi-line
    // array (e.g. its `[1, 2]` element) is data, not structure.
    let mut array_depth = 0usize;
    for line in text.split_inclusive('\n') {
        flags.push(multi.is_some() || array_depth > 0);
        let mut string: Option<char> = None;
        let mut escaped = false;
        let mut comment = false;
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\n' {
                break;
            }
            if let Some(delim) = multi {
                if delim == '"' {
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if ch == '\\' {
                        escaped = true;
                        continue;
                    }
                }
                if ch == delim && chars.peek() == Some(&delim) {
                    let mut lookahead = chars.clone();
                    lookahead.next();
                    if lookahead.next() == Some(delim) {
                        chars.next();
                        chars.next();
                        multi = None;
                    }
                }
                continue;
            }
            if comment {
                continue;
            }
            if let Some(quote) = string {
                if ch == quote {
                    if quote == '"' && escaped {
                        escaped = false;
                    } else {
                        string = None;
                    }
                    continue;
                }
                if quote == '"' && ch == '\\' {
                    escaped = !escaped;
                    continue;
                }
                escaped = false;
                continue;
            }
            match ch {
                '#' => comment = true,
                '[' => array_depth += 1,
                ']' => array_depth = array_depth.saturating_sub(1),
                '"' | '\'' => {
                    let delim = ch;
                    let mut lookahead = chars.clone();
                    if lookahead.next() == Some(delim) && lookahead.next() == Some(delim) {
                        chars.next();
                        chars.next();
                        multi = Some(delim);
                    } else {
                        string = Some(delim);
                    }
                }
                _ => {}
            }
        }
    }
    flags
}

/// Replaces (or inserts) a `key = <toml value>` line inside the `[section]`
/// section of a config file's text, preserving every other line, comment
/// and section. Handles three cases: a matching line already present in the
/// section (replaced), no such line (inserted right after the header), and
/// no section at all (appended). `value` must already be a valid TOML value
/// literal (an escaped quoted string, a number, a boolean). Used by
/// `nostrfy genkey` (private_key), the NIP-86 relay-name changes and the
/// strfry settings merge.
pub(crate) fn set_config_field_in_text(
    text: &str,
    section: &str,
    key: &str,
    value: &str,
) -> String {
    let line = format!("{key} = {value}");
    // Lines that are part of a TOML multi-line string never carry
    // structure: their content may look like a table header or an
    // assignment but must not be treated as one.
    let string_lines = non_structural_lines(text);

    // Locate a real `[section]` header: a line whose trimmed text is the
    // header, or the header followed by whitespace or a comment. A
    // `[section]` inside a comment, a string value or a multi-line string
    // is not a section header and must not match.
    let mut header_start = None;
    let mut offset = 0;
    for (index, l) in text.split_inclusive('\n').enumerate() {
        let t = l.trim();
        if !string_lines.get(index).copied().unwrap_or(false)
            && parse_table_header(t)
                .is_some_and(|(name, is_array)| !is_array && header_name(name) == section)
        {
            header_start = Some(offset);
            break;
        }
        offset += l.len();
    }
    let Some(header_start) = header_start else {
        // No section: append one at the end, using the file's line ending
        // (a CRLF config stays CRLF).
        let ending = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let mut s = text.to_string();
        if !s.ends_with('\n') {
            s.push_str(ending);
        }
        s.push_str(&format!("[{section}]{ending}{line}{ending}"));
        return s;
    };

    // The header line ends at the first newline after its start (or EOF when
    // it is the last line without a trailing newline).
    let header_end = text[header_start..]
        .find('\n')
        .map(|i| header_start + i + 1)
        .unwrap_or(text.len());

    // Bound the section at the next table header line: a bare `[rpc]`, a
    // header with a trailing comment (`[rpc] # management`) or an
    // `[[array-of-tables]]`. Missing any of these let the slice below
    // extend into the next table and overwrite an unrelated key.
    let section_line = text[..header_end].matches('\n').count();
    let mut section_end = text.len();
    let mut cursor = header_end;
    for (index, l) in text[header_end..].split_inclusive('\n').enumerate() {
        if !string_lines
            .get(section_line + index)
            .copied()
            .unwrap_or(false)
            && is_table_header(l.trim())
        {
            section_end = cursor;
            break;
        }
        cursor += l.len();
    }
    let section = &text[header_end..section_end];

    // Case 1: a matching line already exists in the section — replace it.
    // The line must be the key itself (followed by `=`, whitespace or
    // end-of-line), not an unrelated key that merely starts with the key
    // name (unknown keys are warned about but never rejected, so e.g.
    // `private_key_note = "x"` must not be clobbered by genkey).
    // `split_inclusive` keeps each line's original ending, so a CRLF
    // config stays CRLF instead of being silently normalized to LF.
    let lines: Vec<&str> = section.split_inclusive('\n').collect();
    let quoted_double = format!("\"{key}\"");
    let quoted_single = format!("'{key}'");
    if let Some(offset) = lines.iter().enumerate().position(|(index, l)| {
        !string_lines
            .get(section_line + index)
            .copied()
            .unwrap_or(false)
            && l.trim_end_matches(['\n', '\r'])
                .trim_start()
                .strip_prefix(key)
                .or_else(|| {
                    l.trim_end_matches(['\n', '\r'])
                        .trim_start()
                        .strip_prefix(quoted_double.as_str())
                })
                .or_else(|| {
                    l.trim_end_matches(['\n', '\r'])
                        .trim_start()
                        .strip_prefix(quoted_single.as_str())
                })
                .is_some_and(|rest| {
                    rest.is_empty() || rest.starts_with('=') || rest.starts_with([' ', '\t'])
                })
    }) {
        // A matched line that opens a multi-line string owns its value's
        // continuation lines: replace the whole span, or the orphaned
        // continuation would corrupt the file (and a second key would be
        // inserted by an unvalidated writer like `genkey`).
        let flagged = |index: usize| {
            string_lines
                .get(section_line + index)
                .copied()
                .unwrap_or(false)
        };
        let mut value_end = offset;
        if lines.len() > offset + 1 && flagged(offset + 1) {
            value_end = offset + 1;
            while value_end + 1 < lines.len() && flagged(value_end + 1) {
                value_end += 1;
            }
        }
        let mut new_section = String::with_capacity(section.len() + line.len());
        for (i, l) in lines.iter().enumerate() {
            if i == offset {
                let indent: String = l.chars().take_while(|c| c.is_whitespace()).collect();
                let ending = if l.ends_with("\r\n") { "\r\n" } else { "\n" };
                new_section.push_str(&format!("{indent}{line}{ending}"));
            } else if i > offset && i <= value_end {
                // The multi-line value's continuation lines are dropped.
            } else {
                new_section.push_str(l);
            }
        }
        let mut s = text.to_string();
        s.replace_range(header_end..section_end, &new_section);
        return s;
    }

    // Case 2: no matching line — insert it right after the section header
    // line, keeping the header on its own line even when the header is the
    // last line of the file without a trailing newline. The inserted line
    // uses the header's own ending, so a CRLF config stays CRLF.
    let ending = if text[..header_end].ends_with("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut s = text.to_string();
    if header_end >= s.len() {
        // Header is the last line without a trailing newline.
        s.push_str(ending);
        s.push_str(&line);
        s.push_str(ending);
    } else {
        s.insert_str(header_end, &format!("{line}{ending}"));
    }
    s
}

/// [`set_config_field_in_text`] plus a parse check of the result, for the
/// writers that do not validate before publishing (`genkey`, NIP-86): an
/// exotic spelling the line matcher did not recognize (a quoted or dotted
/// header/key) would otherwise turn into a duplicate key and break the
/// next start.
pub(crate) fn rewrite_config_checked(
    text: &str,
    section: &str,
    key: &str,
    value: &str,
) -> anyhow::Result<String> {
    let rewritten = set_config_field_in_text(text, section, key, value);
    toml::from_str::<Config>(&rewritten).map_err(|e| {
        anyhow::anyhow!(
            "the rewritten config would be invalid ({}); refusing to write it",
            toml_error_message(&e, &rewritten)
        )
    })?;
    Ok(rewritten)
}

/// Writes `text` to `path` atomically (temp file + rename) so a crash in
/// the middle of a write never leaves a truncated file behind.
///
/// `secret` must be set when `text` carries secret material (a non-empty
/// `relay.private_key`). The temp file is always created `0600`, but a
/// non-secret write then applies the target's current mode so an ordinary
/// `0644` config stays `0644`. **That widening must never happen to a secret:
/// the content is already written when the mode is applied, so between the
/// `chmod` and the following `rename` the private key sits in a world-readable
/// file** (observed with `IN_ATTRIB` while running `genkey` on a `0644`
/// config: `CREATE 0600` → `CHMOD 0644` → rename → `CHMOD 0600`). A secret
/// write therefore keeps the temp at `0600` through the rename, and `rename`
/// preserves the mode, so the published file is `0600` from the moment its
/// name exists.
pub(crate) fn write_text_atomic(path: &Path, text: &str, secret: bool) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // A symlinked config is written through to its target: the atomic
    // rename would otherwise replace the link with a regular file and leave
    // the target stale. A path that cannot be resolved (a missing file)
    // keeps the original.
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let path = resolved.as_path();
    // A unique, exclusively-created temp file: the old fixed `path.tmp`
    // name let two concurrent writers (NIP-86 config updates, `genkey`)
    // truncate each other's temp, so one rename could publish a
    // half-written config. `create_new` also refuses a planted symlink.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("{}.{nanos}.{seq}.tmp", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let written = (|| -> std::io::Result<()> {
        file.write_all(text.as_bytes())?;
        // Flush to disk before the rename publishes the name: otherwise a
        // crash can leave a truncated file at the final path.
        file.sync_all()
    })();
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if !secret
        && let Ok(meta) = std::fs::metadata(path)
        && meta.is_file()
    {
        // Apply the final mode to the temp *before* the rename, so the
        // published file never appears under the temp's `0600` and then
        // changes mode afterwards: an ordinary (secret-free) `0644` config
        // must stay `0644`. A secret write skips this entirely (see the
        // function docs), and a non-file target (the rename below fails)
        // leaves the temp at `0600`.
        let current = PermissionsExt::mode(&meta.permissions()) & 0o777;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(current));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Warns about config keys the schema does not know (a typo like
/// `server.potr = 9000` would otherwise be silently ignored and the relay
/// start with the default value). Implemented as a warning rather than a
/// hard error because older config files legitimately carry keys the schema
/// dropped (e.g. `software`/`version`).
/// The known config keys per section, used by [`warn_unknown_fields`] to
/// flag typos. A section or key missing from this list makes `nostrfy check`
/// (and every start) warn about perfectly valid settings — the list must
/// cover every serializable field (enforced by the
/// `known_keys_cover_every_serialized_field` test).
fn known_config_keys() -> &'static [(&'static str, &'static [&'static str])] {
    &[
        // `software`/`version` were part of the older config template and
        // are recognized (and ignored) so operators upgrading from it are
        // not warned about them on every start.
        (
            "relay",
            &[
                "name",
                "description",
                "pubkey",
                "contact",
                "icon",
                "post_policy",
                "private_key",
                "public_url",
                "livekit_url",
                "livekit_api_key",
                "livekit_api_secret",
                "livekit_participants_interval_secs",
                "enabled_nips",
                "disabled_nips",
                "reject_ephemeral",
                "enabled_git",
                "enabled_buzz",
                "advertise_nip43",
                "require_pow",
                "new_pubkey_min_age_secs",
                "max_events_per_min_per_pubkey",
                "max_groups",
                "require_auth",
                "send_auth_challenge",
                "enabled_nip78_auth",
                "enabled_command_events",
                "enable_git",
                "software",
                "version",
            ],
        ),
        (
            "server",
            &[
                "host",
                "port",
                "api_host",
                "ws_paths",
                "inbox_write_policy",
                "outbox_write_policy",
                "trusted_proxies",
                "metrics_enabled",
                "omit_version",
                "landing_page_file",
                "assets_dir",
                "management_token",
                "admin_pubkey",
                "require_auth",
                "send_auth_challenge",
            ],
        ),
        (
            "rpc",
            &["management_token", "admin_pubkey", "max_admin_body_bytes"],
        ),
        (
            "limits",
            &[
                "max_connections",
                "max_connections_per_ip",
                "max_ws_message_bytes",
                "socket_recv_buffer_kb",
                "socket_send_buffer_kb",
                "max_filters",
                "max_subscriptions",
                "max_limit",
                "max_count",
                "max_sub_id_len",
                "max_content_bytes",
                "max_tags",
                "max_tag_value_bytes",
                "max_created_at_future_secs",
                "max_neg_items",
                "max_sub_bytes",
                "group_late_publish_secs",
                "max_api_concurrent",
                "max_api_queue_msgs",
                "max_api_limit",
                "max_api_offset",
                "max_api_fetch",
                "max_api_search_bytes",
                "max_out_queue_bytes",
                "ws_idle_timeout_secs",
                "live_batch_interval_ms",
                "live_batch_size",
                "live_buffer",
                "http_read_timeout_secs",
                "max_connections_per_sec_per_ip",
                "max_req_response_bytes",
                "max_ws_message_size",
                "count_limit",
                "neg_max_items",
                "api_max_concurrent",
                "api_max_limit",
                "api_max_offset",
                "api_max_search_bytes",
                "max_created_at_future",
                "max_admin_body_bytes",
                "max_groups",
                "require_pow",
                "max_indexed_words",
                "buffer_size",
                "db_request_timeout_secs",
                "new_pubkey_min_age_secs",
                "db_queue_msgs",
                "db_queue_events",
                "max_conn_per_sec_per_ip",
                "max_events_per_min_per_pubkey",
            ],
        ),
        (
            "database",
            &[
                "path",
                "max_dbs",
                "max_readers",
                "map_size",
                "max_map_size",
                "purge_interval_secs",
                "reader_threads",
                "search_index",
                "max_indexed_words",
                "meta_index",
                "db_buffer_size",
                "db_request_timeout_secs",
                "disabled_fsync",
                "max_db_queue_msgs",
                "max_db_queue_events",
                "max_db_queue_bytes",
                "map_max_size",
            ],
        ),
        (
            "daemon",
            &[
                "pid_file",
                "log_file",
                "stats_file",
                "stats_interval_secs",
                "max_log_size_bytes",
                "max_log_files",
                "log_max_size_bytes",
                "log_max_files",
            ],
        ),
        (
            "access",
            &[
                "blocked_kinds",
                "allowed_kinds",
                "blocked_ips",
                "restrict_relay",
                "method_grants",
            ],
        ),
        (
            "blossom",
            &[
                "host",
                "storage",
                "local_path",
                "max_upload_bytes",
                "min_free_bytes",
                "s3_endpoint",
                "s3_region",
                "s3_bucket",
                "s3_access_key",
                "s3_secret_key",
                "restrict_uploads",
                "brotli",
                "brotli_max_bytes",
            ],
        ),
    ]
}

/// Collects the unknown-section/key warnings for a raw config file.
/// Returned (not logged) so tests can assert on them; callers log each
/// entry. A legacy alias must never appear here (it is deprecated, not
/// unknown).
fn warn_unknown_fields(raw: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    let Ok(value) = toml::from_str::<toml::Value>(raw) else {
        return warnings;
    };
    let known = known_config_keys();
    let Some(table) = value.as_table() else {
        return warnings;
    };
    // Unknown top-level sections (e.g. a typo'd `[serve]` instead of
    // `[server]`) are silently ignored by serde; warn so the operator
    // notices the section never took effect.
    for (section, table) in table {
        let Some(keys) = known.iter().find(|(s, _)| s == section).map(|(_, k)| *k) else {
            warnings.push(format!(
                "unknown config section [{section}] is ignored; check the spelling \
                 (the relay runs with the defaults for this section)"
            ));
            continue;
        };
        let Some(table) = table.as_table() else {
            continue;
        };
        for (key, _) in table {
            if !keys.contains(&key.as_str()) {
                warnings.push(format!(
                    "unknown config key [{section}].{key} is ignored; check the spelling \
                     (the relay runs with the default for this field)"
                ));
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nip91_advertisement_respects_configuration() {
        let mut cfg = Config::default();
        let access = AccessControl::default();
        assert!(cfg.effective_supported_nips(&access).contains(&91));
        cfg.relay.disabled_nips.push(91);
        assert!(!cfg.nip_enabled(91));
        assert!(!cfg.effective_supported_nips(&access).contains(&91));
        cfg.relay.enabled_nips = vec![1, 91];
        assert!(cfg.nip_enabled(91));
        assert!(cfg.effective_supported_nips(&access).contains(&91));
    }

    #[test]
    fn known_keys_cover_every_serialized_field() {
        // The `warn_unknown_fields` list must cover every serializable
        // config field, or `nostrfy check` (and every start) warns about
        // perfectly valid settings. Serialize the default config and
        // cross-check every emitted section and key against the list.
        let cfg = Config::default();
        let raw = toml::to_string(&cfg).unwrap();
        let value: toml::Value = toml::from_str(&raw).unwrap();
        let known = known_config_keys();
        for (section, keys) in known {
            let Some(table) = value.get(*section).and_then(toml::Value::as_table) else {
                continue;
            };
            for key in table.keys() {
                assert!(
                    keys.contains(&key.as_str()),
                    "config key [{section}].{key} is missing from the known-keys list"
                );
            }
        }
        for section in value.as_table().unwrap().keys() {
            assert!(
                known.iter().any(|(s, _)| s == section),
                "config section [{section}] is missing from the known-keys list"
            );
        }
    }

    #[test]
    fn configuration_md_full_example_uses_known_keys() {
        // The documented full example must be authoritative: every key it
        // shows must be a real config key. A key under the wrong section
        // (e.g. `enabled_nip78_auth` under `[server]`) is silently ignored
        // at runtime, so the example would teach a configuration that does
        // not apply.
        let docs = std::fs::read_to_string("docs/CONFIGURATION.md")
            .expect("docs/CONFIGURATION.md is readable from the crate root");
        let example = docs
            .split_once("## 13. Full example")
            .and_then(|(_, rest)| rest.split_once("```toml\n"))
            .and_then(|(_, rest)| rest.split_once("\n```"))
            .map(|(block, _)| block)
            .expect("the full example TOML block must be present");
        let value: toml::Value = toml::from_str(example).expect("the full example is valid TOML");
        let known = known_config_keys();
        for (section, table) in value.as_table().unwrap() {
            let Some(keys) = known
                .iter()
                .find(|(s, _)| s == section)
                .map(|(_, keys)| *keys)
            else {
                panic!("unknown section [{section}] in the full example");
            };
            for key in table.as_table().unwrap().keys() {
                assert!(
                    keys.contains(&key.as_str()),
                    "[{section}].{key} from the full example is not a real config key \
                     (it would be silently ignored)"
                );
            }
        }
        // The typed loader must accept the example too (serde shape).
        toml::from_str::<Config>(example).expect("the full example must deserialize");
        // Completeness goes the other way too: every serialized field must
        // appear in the example, or operators will not discover the key
        // (and copy-paste runs it at an invisible default).
        let default_value: toml::Value =
            toml::Value::try_from(Config::default()).expect("the default config serializes");
        let example_value: toml::Value =
            toml::from_str(example).expect("the full example must deserialize");
        for (section, table) in default_value.as_table().unwrap() {
            let example_table = example_value
                .get(section)
                .and_then(toml::Value::as_table)
                .unwrap_or_else(|| panic!("[{section}] is missing from the full example"));
            for key in table.as_table().unwrap().keys() {
                assert!(
                    example_table.contains_key(key),
                    "[{section}].{key} is a real config key but missing from the full example"
                );
            }
        }
    }

    #[test]
    fn shipped_examples_only_advertise_relay_side_nips() {
        // Client-side NIPs (e.g. NIP-04) in `enabled_nips` are silently
        // filtered out of the advertised list, so listing one in a shipped
        // example teaches a no-op. Every example must only enable NIPs the
        // relay can actually gate or advertise.
        let dir = std::path::Path::new("examples");
        let mut checked = 0;
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("examples/ is readable from the crate root")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "toml"))
            .collect();
        entries.sort();
        for path in entries {
            let raw = std::fs::read_to_string(&path).unwrap();
            let cfg: Config = toml::from_str(&raw)
                .unwrap_or_else(|e| panic!("{} must parse: {e}", path.display()));
            checked += 1;
            for nip in cfg
                .relay
                .enabled_nips
                .iter()
                .chain(&cfg.relay.disabled_nips)
            {
                assert!(
                    RELAY_NIPS.contains(nip),
                    "{} lists non-relay NIP {nip}, which has no relay-side behavior to toggle",
                    path.display()
                );
            }
        }
        assert!(checked > 0, "expected example configs to check");
    }

    #[cfg(test)]
    fn set_relay_field_in_text(text: &str, field: &str, value: &str) -> String {
        set_config_field_in_text(text, "relay", field, &format!("\"{}\"", toml_escape(value)))
    }

    #[test]
    fn set_relay_field_does_not_clobber_prefix_matches() {
        // Unknown keys are warned about but never rejected, so a line that
        // merely starts with the field name (e.g. `name_note`) must not be
        // replaced — only the exact `field = ...` line is.
        let text = "[relay]\nname = \"relay\"\nname_note = \"keep\"\nother = 1\n";
        let out = set_relay_field_in_text(text, "name", "renamed");
        assert!(out.contains("name = \"renamed\""), "{out}");
        assert!(out.contains("name_note = \"keep\""), "{out}");
        assert!(out.contains("other = 1"), "{out}");
        // The same boundary protects the private key: `private_key_note`
        // is not the `private_key` line.
        let text = "[relay]\nprivate_key_note = \"x\"\n";
        let out = set_relay_field_in_text(text, "private_key", "ab");
        assert!(out.contains("private_key = \"ab\""), "{out}");
        assert!(out.contains("private_key_note = \"x\""), "{out}");
    }

    #[test]
    fn section_with_a_trailing_comment_still_bounds_the_section() {
        // A header with a trailing comment (`[rpc] # management`) is a real
        // table boundary: without recognizing it the edit slipped into the
        // next section and overwrote an unrelated key (e.g. `blossom.host`).
        let text = "[server]\nport = 8080\n\n[rpc] # management\nmanagement_token = \"\"\n\n\
                    [blossom] # uploads\nhost = \"\"\n";
        let out = set_config_field_in_text(text, "server", "host", "\"0.0.0.0\"");
        assert!(
            out.contains("[server]\nhost = \"0.0.0.0\"\nport = 8080"),
            "the key is inserted into its own section: {out}"
        );
        assert!(
            out.contains("host = \"\""),
            "the later section's key must stay untouched: {out}"
        );
    }

    #[test]
    fn multiline_strings_are_not_treated_as_structure() {
        // A `[limits]` line inside a multi-line string is content, not a
        // header: the edit must stay in `[server]` (and append a real
        // section) instead of rewriting the string.
        let text = "[server]\nconf = \"\"\"\n[limits]\n\"\"\"\n\nmax_tags = 5\nport = 8080\n";
        let out = set_config_field_in_text(text, "limits", "max_tags", "7");
        assert!(
            out.contains("\"\"\"\n[limits]\n\"\"\""),
            "the string content stays: {out}"
        );
        assert!(
            out.contains("[limits]\nmax_tags = 7"),
            "a real section is appended: {out}"
        );
        assert!(out.contains("max_tags = 5"), "the server key stays: {out}");
        // A key line inside a multi-line string is not replaced either.
        let text = "[limits]\nnote = \"\"\"\nmax_tags = 999\n\"\"\"\nmax_tags = 100\n";
        let out = set_config_field_in_text(text, "limits", "max_tags", "7");
        assert!(
            out.contains("max_tags = 999"),
            "the string content stays: {out}"
        );
        assert!(out.contains("max_tags = 7"), "{out}");
        assert!(!out.contains("max_tags = 100"), "{out}");
    }

    #[test]
    fn array_of_tables_bounds_the_section() {
        // `[[relay.items]]` starts a new table: the `[relay]` section ends
        // before it, so an insertion lands in `[relay]`, not in the array.
        let text = "[relay]\ndescription = \"keep\"\n\n[[relay.items]]\nname = \"old-item\"\n";
        let out = set_config_field_in_text(text, "relay", "name", "\"new\"");
        assert!(
            out.contains("name = \"old-item\""),
            "the array table stays: {out}"
        );
        assert!(
            out.contains("[relay]\nname = \"new\""),
            "the key is inserted into [relay]: {out}"
        );
    }

    #[test]
    fn a_multiline_value_is_replaced_as_a_whole() {
        // A key whose value spans multiple lines must be replaced with its
        // continuation lines: replacing only the opening line would leave
        // orphaned content (and an unvalidated writer like `genkey` would
        // corrupt the file with a second key).
        let text = "[relay]\nname = \"\"\"old\nvalue\"\"\"\nport = 1\n";
        let out = set_config_field_in_text(text, "relay", "name", "\"new\"");
        assert!(out.contains("name = \"new\""), "{out}");
        assert!(!out.contains("old"), "{out}");
        assert!(!out.contains("value\"\"\""), "{out}");
        assert!(out.contains("port = 1"), "{out}");
        let cfg: Config = toml::from_str(&out).expect("the rewritten config must parse");
        assert_eq!(cfg.relay.name, "new");
    }

    #[test]
    fn an_empty_quoted_header_segment_does_not_match() {
        // `["".relay]` names the path `.relay`, not `relay`: a rewrite must
        // not land in it (a new `[relay]` section is appended instead).
        let text = "[\"\".relay]\nname = \"trap\"\n";
        let out = set_config_field_in_text(text, "relay", "name", "\"new\"");
        assert!(out.contains("name = \"trap\""), "{out}");
        assert!(out.contains("[relay]\nname = \"new\""), "appended: {out}");
    }

    #[test]
    fn crlf_configs_keep_crlf_on_insert() {
        let text = "[relay]\r\nname = \"old\"\r\n";
        let out = set_config_field_in_text(text, "relay", "private_key", "\"ab\"");
        assert!(out.contains("private_key = \"ab\"\r\n"), "{out:?}");
        assert!(!out.contains("private_key = \"ab\"\n"), "{out:?}");
        // Appending a whole section keeps the file's ending too.
        let text = "[rpc]\r\nx = 1\r\n";
        let out = set_config_field_in_text(text, "relay", "name", "\"new\"");
        assert!(out.contains("[relay]\r\nname = \"new\"\r\n"), "{out:?}");
    }

    #[test]
    fn an_escaped_header_name_matches() {
        // `["\u0072elay"]` decodes to the `relay` table; the rewrite must
        // recognize it instead of refusing (or duplicating).
        let text = "[\"\\u0072elay\"]\nname = \"old\"\n";
        let out = set_config_field_in_text(text, "relay", "name", "\"new\"");
        assert!(out.contains("name = \"new\""), "{out}");
        assert!(!out.contains("name = \"old\""), "{out}");
    }

    #[test]
    fn quoted_table_names_and_headers_are_matched() {
        // A quoted name with a comma is a real table, not an array element:
        // the edit must stay in `[relay]`.
        let text = "[relay]\ndescription = \"keep\"\n\n[\"a,b\"]\nname = \"other\"\n";
        let out = set_config_field_in_text(text, "relay", "name", "\"new\"");
        assert!(out.contains("name = \"other\""), "{out}");
        assert!(out.contains("[relay]\nname = \"new\""), "{out}");
        // Whitespace and quoted spellings of the target table match.
        for text in [
            "[ relay ]\nname = \"old\"\n",
            "[\"relay\"]\nname = \"old\"\n",
            "['relay']\nname = \"old\"\n",
        ] {
            let out = set_config_field_in_text(text, "relay", "name", "\"new\"");
            assert!(out.contains("name = \"new\""), "{text} => {out}");
            assert!(!out.contains("name = \"old\""), "{text} => {out}");
        }
        // A quoted key inside the section is replaced, not duplicated.
        let text = "[relay]\n\"private_key\" = \"old\"\n";
        let out = set_config_field_in_text(text, "relay", "private_key", "\"new\"");
        assert!(out.contains("private_key = \"new\""), "{out}");
        assert!(!out.contains("\"private_key\""), "{out}");
    }

    #[test]
    fn a_multiline_array_does_not_bound_the_section() {
        // A nested-array element line like `[1, 2]` is data, not a header:
        // a key after it must still be replaceable (an unvalidated writer
        // like `genkey` would otherwise insert a duplicate key).
        let text = "[relay]\nmatrix = [\n  [1, 2]\n]\nname = \"old\"\n";
        let out = set_config_field_in_text(text, "relay", "name", "\"new\"");
        assert!(out.contains("name = \"new\""), "{out}");
        assert!(!out.contains("name = \"old\""), "{out}");
        assert!(out.contains("[1, 2]"), "the array survives: {out}");
        let cfg: Config = toml::from_str(&out).expect("the rewritten config must parse");
        assert_eq!(cfg.relay.name, "new");
    }

    #[test]
    fn a_key_after_a_multiline_value_is_found() {
        // A real key on a line that follows a closed multi-line string must
        // still be replaceable.
        let text = "[relay]\nconf = \"\"\"\n[limits]\n\"\"\"\nname = \"old\"\n";
        let out = set_config_field_in_text(text, "relay", "name", "\"new\"");
        assert!(out.contains("name = \"new\""), "{out}");
        assert!(out.contains("\"\"\"\n[limits]\n\"\"\""), "{out}");
    }

    #[test]
    fn legacy_aliases_apply_and_warn() {
        // A config written for the old layout is accepted: every legacy
        // key lands in its new location.
        let raw = r#"
[relay]
enable_git = true
[server]
require_auth = true
send_auth_challenge = false
[limits]
require_pow = 4
new_pubkey_min_age_secs = 60
max_events_per_min_per_pubkey = 30
max_groups = 7
max_ws_message_size = 4096
count_limit = 123
neg_max_items = 99
max_created_at_future = 300
max_conn_per_sec_per_ip = 5
api_max_concurrent = 3
api_max_limit = 11
api_max_offset = 22
api_max_search_bytes = 33
max_admin_body_bytes = 1024
max_indexed_words = 64
buffer_size = 512
db_request_timeout_secs = 9
db_queue_msgs = 88
db_queue_events = 77
[database]
map_max_size = 1073741824
[daemon]
log_max_size_bytes = 12345
log_max_files = 2
"#;
        let cfg: Config = toml::from_str(raw).unwrap();
        let mut cfg = cfg;
        let warnings = apply_legacy_aliases(raw, &mut cfg);
        assert!(
            !warnings.is_empty(),
            "the applied legacy aliases must warn about the migration"
        );
        assert!(cfg.relay.enabled_git);
        assert!(cfg.relay.require_auth);
        assert!(!cfg.relay.send_auth_challenge);
        assert_eq!(cfg.relay.require_pow, 4);
        assert_eq!(cfg.relay.new_pubkey_min_age_secs, 60);
        assert_eq!(cfg.relay.max_events_per_min_per_pubkey, 30);
        assert_eq!(cfg.relay.max_groups, 7);
        assert_eq!(cfg.limits.max_ws_message_bytes, 4096);
        assert_eq!(cfg.limits.max_count, 123);
        assert_eq!(cfg.limits.max_neg_items, 99);
        assert_eq!(cfg.limits.max_created_at_future_secs, 300);
        assert_eq!(cfg.limits.max_connections_per_sec_per_ip, 5);
        assert_eq!(cfg.limits.max_api_concurrent, 3);
        assert_eq!(cfg.limits.max_api_limit, 11);
        assert_eq!(cfg.limits.max_api_offset, 22);
        assert_eq!(cfg.limits.max_api_search_bytes, 33);
        assert_eq!(cfg.rpc.max_admin_body_bytes, 1024);
        assert_eq!(cfg.database.max_indexed_words, 64);
        assert_eq!(cfg.database.db_buffer_size, 512);
        assert_eq!(cfg.database.db_request_timeout_secs, 9);
        assert_eq!(cfg.database.max_db_queue_msgs, 88);
        assert_eq!(cfg.database.max_db_queue_events, 77);
        assert_eq!(cfg.database.max_map_size, 1 << 30);
        assert_eq!(cfg.daemon.max_log_size_bytes, 12345);
        assert_eq!(cfg.daemon.max_log_files, 2);
    }

    #[test]
    fn current_keys_win_over_legacy_aliases() {
        // A partly migrated config must not have the deprecated key override
        // the current one.
        let raw = r#"
[limits]
count_limit = 5
max_count = 2000
max_admin_body_bytes = 1024
[server]
require_auth = true
[relay]
require_auth = false
[rpc]
max_admin_body_bytes = 2048
"#;
        let mut cfg: Config = toml::from_str(raw).unwrap();
        let warnings = apply_legacy_aliases(raw, &mut cfg);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("deprecated and ignored")),
            "a set current key must warn about the ignored alias: {warnings:?}"
        );
        assert_eq!(cfg.limits.max_count, 2000, "the current key must win");
        assert!(!cfg.relay.require_auth, "the current key must win");
        assert_eq!(cfg.rpc.max_admin_body_bytes, 2048);
    }

    #[test]
    fn config_load_applies_legacy_aliases() {
        // Regression: the alias table was compiled out (`#[cfg(test)]`), so
        // a config written for an older layout silently kept the defaults
        // for every key that moved (the old keys are "known", so the
        // unknown-key warning never fired either).
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("nostrfy-config-alias-test")
            .join(format!("{:x}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");
        std::fs::write(
            &path,
            r#"
[limits]
count_limit = 77
neg_max_items = 9

[database]
map_max_size = 1073741824
"#,
        )
        .unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.limits.max_count, 77, "count_limit must migrate");
        assert_eq!(cfg.limits.max_neg_items, 9, "neg_max_items must migrate");
        assert_eq!(
            cfg.database.max_map_size, 1_073_741_824,
            "database.map_max_size must migrate"
        );
    }

    #[test]
    fn legacy_server_rpc_credentials_migrate() {
        // Before the RPC settings moved to `[rpc]` they lived under
        // `[server]`: an upgraded config must keep its management
        // credentials instead of silently disabling NIP-86.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("nostrfy-config-alias-test")
            .join(format!("{:x}-server-rpc-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");
        std::fs::write(
            &path,
            format!(
                "[server]\nmanagement_token = \"tok\"\nadmin_pubkey = \"{}\"\n",
                "AB".repeat(32)
            ),
        )
        .unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.rpc.management_token, "tok");
        assert_eq!(
            cfg.rpc.admin_pubkey,
            "ab".repeat(32),
            "the identity key is normalized at the config boundary"
        );
    }

    #[test]
    fn invalid_legacy_string_credentials_warn_and_ignore() {
        // A non-string legacy credential must not silently clear NIP-86
        // credentials while the operator believes they migrated: the
        // value is ignored (the field default) with an explicit warning,
        // like the boolean aliases.
        let raw = "[server]\nmanagement_token = 123\nadmin_pubkey = true\n";
        let cfg: Config = toml::from_str(raw).unwrap();
        let mut cfg = cfg;
        let warnings = apply_legacy_aliases(raw, &mut cfg);
        assert_eq!(cfg.rpc.management_token, "");
        assert_eq!(cfg.rpc.admin_pubkey, "");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("server.management_token") && w.contains("string")),
            "a mistyped management_token must warn explicitly: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("server.admin_pubkey") && w.contains("string")),
            "a mistyped admin_pubkey must warn explicitly: {warnings:?}"
        );
    }

    #[test]
    fn invalid_legacy_integer_falls_back_to_the_default() {
        // A negative/overflowing legacy integer must not wrap into a huge
        // value (nor panic): the safe default is used, with a warning.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("nostrfy-config-alias-test")
            .join(format!("{:x}-bad-int-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");
        std::fs::write(&path, "[limits]\nrequire_pow = 300\n").unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.relay.require_pow, 0, "an out-of-range value is dropped");
    }

    #[test]
    fn current_keys_do_not_warn_about_absent_legacy_keys() {
        // Regression: the alias warning fired whenever the *new* key was
        // present, even when the old key was not in the file at all — so a
        // config with only current keys printed dozens of false
        // "deprecated and ignored" warnings.
        let raw = r#"
[relay]
require_auth = false
max_groups = 7
[limits]
max_count = 2000
[rpc]
max_admin_body_bytes = 2048
[database]
max_map_size = 1073741824
[daemon]
max_log_files = 2
"#;
        let mut cfg: Config = toml::from_str(raw).unwrap();
        let warnings = apply_legacy_aliases(raw, &mut cfg);
        assert!(
            warnings.is_empty(),
            "a config without legacy keys must not warn: {warnings:?}"
        );
    }

    #[test]
    fn legacy_aliases_do_not_wrap_invalid_values() {
        // The old serde field types rejected a negative or overflowing
        // value at load time; an alias must not silently wrap one into a
        // huge number. Invalid values degrade to 0 (safe defaults).
        let raw = "[limits]\ncount_limit = -5\nmax_groups = -1\n";
        let cfg: Config = toml::from_str(raw).unwrap();
        let mut cfg = cfg;
        let warnings = apply_legacy_aliases(raw, &mut cfg);
        assert!(
            !warnings.is_empty(),
            "invalid legacy values must still warn about the deprecated keys"
        );
        assert_eq!(
            cfg.limits.max_count, 0,
            "a negative count_limit must not wrap"
        );
        assert_eq!(
            cfg.relay.max_groups, 0,
            "a negative max_groups must not wrap"
        );
    }

    #[test]
    fn legacy_aliases_in_known_keys_are_not_unknown() {
        // The legacy keys must be recognized by `warn_unknown_fields`:
        // they are deprecated, not unknown.
        let raw = "[limits]\ncount_limit = 5\n";
        assert!(
            warn_unknown_fields(raw).is_empty(),
            "a deprecated alias must not warn as unknown"
        );
        // ...while a genuinely unknown key in the same section still does.
        let unknown = warn_unknown_fields("[limits]\ncount_lmiiit = 5\n");
        assert_eq!(unknown.len(), 1, "one warning per unknown key");
        assert!(
            unknown[0].contains("count_lmiiit"),
            "the warning must name the key: {}",
            unknown[0]
        );
        // The known-keys list guards every alias below via
        // `known_keys_cover_every_serialized_field` and the alias table.
        let known = known_config_keys();
        for (old_section, old_key, _, _) in LEGACY_ALIASES {
            let keys = known
                .iter()
                .find(|(s, _)| s == old_section)
                .map(|(_, k)| *k)
                .unwrap();
            assert!(
                keys.contains(old_key),
                "legacy key [{old_section}].{old_key} must stay in the known-keys list"
            );
        }
    }

    #[test]
    fn blossom_allowlist_pubkey_validation() {
        assert!(is_pubkey_or_npub(&"a".repeat(64)));
        assert!(is_pubkey_or_npub(
            "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6"
        ));
        assert!(!is_pubkey_or_npub("not-a-pubkey"));
        assert!(!is_pubkey_or_npub(&"a".repeat(63)));
    }

    #[test]
    fn absolutize_paths_anchors_blossom_storage() {
        let mut cfg = Config::default();
        cfg.blossom.local_path = PathBuf::from("./data/images");
        cfg.database.path = PathBuf::from("./data");
        cfg.server.landing_page_file = "./landing.html".into();
        cfg.server.assets_dir = "./assets".into();
        let dir = std::env::temp_dir().join("nostrfy-abs-test");
        let _ = std::fs::create_dir_all(&dir);
        // On macOS the temp dir is behind a symlink, which the code under test resolves.
        let dir = dir.canonicalize().unwrap();
        let cfg_path = dir.join("nostrfy.toml");
        cfg.absolutize_paths(&cfg_path);
        assert!(
            cfg.blossom.local_path.is_absolute(),
            "blossom path is anchored"
        );
        assert_eq!(
            cfg.blossom.local_path,
            dir.join("data/images"),
            "relative blossom path resolves against the config directory"
        );
        assert_eq!(cfg.database.path, dir.join("data"));
        assert_eq!(
            cfg.server.landing_page_file,
            dir.join("landing.html").to_string_lossy()
        );
        assert_eq!(cfg.server.assets_dir, dir.join("assets").to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_path_survives_absolutization_and_is_rejected() {
        // Anchoring an empty path to the config directory used to make the
        // "must not be empty" validation unreachable: `database.path = ""`
        // silently opened the LMDB environment next to the config file.
        let mut cfg = Config::default();
        cfg.database.path = PathBuf::new();
        let dir = std::env::temp_dir().join("nostrfy-empty-path-test");
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("nostrfy.toml");
        cfg.absolutize_paths(&cfg_path);
        assert!(
            cfg.database.path.as_os_str().is_empty(),
            "an empty path must stay empty, not become the config directory"
        );
        let error = cfg
            .validate()
            .expect_err("an empty database.path must be rejected");
        assert!(
            error
                .to_string()
                .contains("database.path must not be empty"),
            "the error must name the field: {error}"
        );
        // The daemon paths are validated the same way.
        cfg.database.path = dir.join("data");
        cfg.daemon.log_file = PathBuf::new();
        let error = cfg
            .validate()
            .expect_err("an empty log_file must be rejected");
        assert!(
            error.to_string().contains("daemon.pid_file"),
            "the error must name the daemon paths: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn limits_defaults_are_safe_and_roundtrip() {
        // The hardened defaults: a per-IP connection cap and an idle
        // timeout are on, and the new rate limits default to off (opt-in).
        let cfg = Config::default();
        assert_eq!(cfg.limits.max_connections_per_ip, 64);
        assert_eq!(cfg.limits.ws_idle_timeout_secs, 300);
        assert_eq!(cfg.limits.http_read_timeout_secs, 30);
        assert_eq!(cfg.limits.max_connections_per_sec_per_ip, 0);
        assert_eq!(cfg.relay.max_events_per_min_per_pubkey, 0);
        assert_eq!(cfg.rpc.max_admin_body_bytes, 64 * 1024);
        assert_eq!(cfg.relay.max_groups, 1_000);
        assert_eq!(cfg.limits.max_req_response_bytes, 32 * 1024 * 1024);
        // The moved keys keep their pre-reorg defaults: the legacy
        // `[server]` send_auth_challenge default was true.
        assert!(!cfg.relay.require_auth && cfg.relay.send_auth_challenge);
        // The written default file loads back with the same values.
        let dir = std::env::temp_dir().join("nostrfy-config-limits-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");
        Config::write_default(&path).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.limits.max_connections_per_ip, 64);
        assert_eq!(loaded.limits.ws_idle_timeout_secs, 300);
        assert_eq!(loaded.limits.http_read_timeout_secs, 30);
        assert_eq!(loaded.limits.max_connections_per_sec_per_ip, 0);
        assert_eq!(loaded.relay.max_events_per_min_per_pubkey, 0);
        assert_eq!(loaded.limits.max_req_response_bytes, 32 * 1024 * 1024);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_secret_write_is_never_published_world_readable() {
        // Regression: `genkey` rewrites the config with the relay private
        // key. The temp file is created 0600 and then had the *target's*
        // current mode applied before the rename, so on a 0644 config the
        // secret sat in a world-readable file between the chmod and the
        // rename (observed with inotify: `CREATE 0600` -> `CHMOD 0644` ->
        // rename -> `CHMOD 0600`). `rename` preserves the mode, so a secret
        // write must keep the temp at 0600 the whole way.
        use std::os::unix::fs::PermissionsExt;
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("nostrfy-secret-write-test")
            .join(format!("{:x}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");
        // The realistic setup: an operator copied the example config, so it
        // is 0644 and holds no key yet.
        std::fs::write(&path, "a = 1").unwrap();
        assert_eq!(
            PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions()) & 0o777,
            0o644
        );

        write_text_atomic(&path, "private_key = \"deadbeef\"", true).unwrap();
        let mode = PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions()) & 0o777;
        assert_eq!(
            mode, 0o600,
            "writing a secret must publish the file as 0600 even when the target was 0644"
        );
        // No temp file may survive with the secret in it.
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "the temp file must not be left behind: {leftovers:?}"
        );

        // A secret-free write still keeps an ordinary 0644 config readable,
        // which is what the flag is for.
        let plain = dir.join("plain.toml");
        std::fs::write(&plain, "a = 1").unwrap();
        write_text_atomic(&plain, "a = 2", false).unwrap();
        assert_eq!(
            PermissionsExt::mode(&std::fs::metadata(&plain).unwrap().permissions()) & 0o777,
            0o644,
            "a secret-free write must not narrow an ordinary 0644 config"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_errors_do_not_echo_the_offending_line() {
        // The TOML error is printed on stderr by `check`/`start` and logged
        // by the SIGHUP reload path, and the daemon log is world-readable:
        // a broken secret line must not be copied into it. The location is
        // kept so the file can still be fixed.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("nostrfy-config-secret-error-test")
            .join(format!("{:x}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");

        // A missing closing quote: the toml crate's Display would append the
        // raw line (`private_key = "SUPERSECRET...`) and a caret.
        std::fs::write(
            &path,
            "[relay]\nname = \"ok\"\nprivate_key = \"SUPERSECRETKEY0123456789\n",
        )
        .unwrap();
        let error = Config::load(&path).expect_err("the broken config must be rejected");
        let message = format!("{error}");
        assert!(
            !message.contains("SUPERSECRETKEY0123456789"),
            "the error must not echo the secret line: {message}"
        );
        assert!(
            message.contains("line 3"),
            "the error must keep the location so the file can be fixed: {message}"
        );

        // A valid secret line stays valid: the redaction must not reject a
        // well-formed config.
        std::fs::write(
            &path,
            format!(
                "[relay]\nname = \"ok\"\nprivate_key = \"{}\"\n",
                "01".repeat(32)
            ),
        )
        .unwrap();
        assert!(
            Config::load(&path).is_ok(),
            "a well-formed config must still load"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_default_creates_0600_config() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("nostrfy-init-test")
            .join(format!("{:x}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");
        Config::write_default(&path).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).unwrap().permissions(),
        ) & 0o777;
        assert_eq!(
            mode, 0o600,
            "a freshly created config must not be world-readable"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_default_does_not_follow_a_symlink() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("nostrfy-init-symlink-test")
            .join(format!("{:x}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, "do not overwrite").unwrap();
        let link = dir.join("nostrfy.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(
            Config::write_default(&link).is_err(),
            "a pre-created symlink must be refused, not followed"
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "do not overwrite",
            "the symlink target must stay untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_text_atomic_preserves_target_permissions() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join("nostrfy-config-write-test")
            .join(format!("{:x}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");
        std::fs::write(&path, "a = 1").unwrap();
        // A genkey-style 0600 config: the atomic rewrite (NIP-86
        // `changerelay*` persistence) must not revert it to 0644.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_text_atomic(&path, "a = 2", false).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).unwrap().permissions(),
        ) & 0o777;
        assert_eq!(
            mode, 0o600,
            "the atomic rewrite must preserve the secret file's permissions"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a = 2");
        // A plain (secret-free) 0644 config stays 0644.
        let plain = dir.join("plain.toml");
        std::fs::write(&plain, "a = 1").unwrap();
        write_text_atomic(&plain, "a = 2", false).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&plain).unwrap().permissions(),
        ) & 0o777;
        assert_eq!(mode, 0o644, "a plain config keeps its mode");
        // A symlinked config is written through to its target: the link
        // must survive and the target must hold the new content.
        let real = dir.join("real.toml");
        std::fs::write(&real, "a = 1").unwrap();
        let link = dir.join("link.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write_text_atomic(&link, "a = 3", false).unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the symlink must not be replaced by a regular file"
        );
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "a = 3");
        // When the rename cannot complete (the target is a directory),
        // the temp is removed again and nothing world-readable is left
        // behind.
        let dir_target = dir.join("adir");
        std::fs::create_dir(&dir_target).unwrap();
        assert!(write_text_atomic(&dir_target, "x", false).is_err());
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "a failed write must not leave temp files: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_config_roundtrip() {
        let dir = std::env::temp_dir().join("nostrfy-config-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");
        Config::write_default(&path).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.server.port, 8080);
        assert!(
            cfg.effective_supported_nips(&crate::config::AccessControl::default())
                .contains(&1)
        );
        assert!(
            cfg.effective_supported_nips(&crate::config::AccessControl::default())
                .contains(&11)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nip_kinds_has_no_entries_outside_relay_nips() {
        // Every `nip_kinds` arm is only reached for entries of RELAY_NIPS
        // (the advertisement filter iterates that list): an arm for a NIP
        // outside it is dead code. NIP-28 imposes no relay requirements and
        // is not advertised, so its arm was removed.
        assert!(Config::nip_kinds(28).is_none());
        assert!(Config::nip_kinds(2).is_none());
        assert!(Config::nip_kinds(99).is_none());
        // A reachable arm still resolves.
        assert_eq!(Config::nip_kinds(29).unwrap()[0], 9000);
    }

    #[test]
    fn only_relay_nips_are_advertised() {
        // The key/credential-dependent NIPs (29/43/66/86) have their own
        // prerequisite test; configure them here so this test focuses on
        // the kind filters.
        let mut cfg = Config::default();
        cfg.relay.private_key = "11".repeat(32);
        cfg.rpc.management_token = "token".to_string();
        let access = AccessControl::default();
        let nips = cfg.effective_supported_nips(&access);
        // Relay-side NIPs are advertised.
        for n in [
            1, 9, 11, 13, 17, 22, 26, 29, 32, 33, 40, 42, 45, 46, 47, 50, 57, 59, 62, 65, 66, 67,
            70, 77, 78, 84, 85, 86, 87, 88, 91, 94, 98,
        ] {
            assert!(nips.contains(&n), "NIP-{n} must be advertised");
        }
        // NIP-43 is membership-enforcement metadata, not a generic role
        // store: an open relay must not advertise it or Buzz-style clients
        // gate onboarding on a membership list that is not enforced.
        assert!(
            !nips.contains(&43),
            "an open relay must not advertise NIP-43"
        );
        cfg.relay.advertise_nip43 = true;
        assert!(
            cfg.effective_supported_nips(&access).contains(&43),
            "advertise_nip43 must opt a role-managed relay in"
        );
        // NIP-34 (git) is gated behind `enable_git` (default false).
        assert!(
            !nips.contains(&34),
            "NIP-34 must not be advertised while enable_git is false"
        );
        // Client-side NIPs without relay-side behaviour must not be
        // advertised (NIP-11). NIP-28 explicitly "imposes no additional
        // requirements on relays". The advertised client-side set (17/22/32/
        // 46/47/57/59/65/78/84/85/87/88/94) is deliberate: their events are
        // stored and served. NIP-A3 (kind 10133) is served but has no integer
        // identifier, so it cannot appear in the numeric list.
        for n in [2, 3, 5, 19, 28, 51, 68, 99] {
            assert!(
                !nips.contains(&n),
                "client-side NIP-{n} must not be advertised"
            );
        }
        // `enable_git = true` advertises NIP-34.
        let mut cfg = Config::default();
        cfg.relay.enabled_git = true;
        assert!(
            cfg.effective_supported_nips(&access).contains(&34),
            "NIP-34 must be advertised when enable_git is true"
        );
        // An explicit allowlist still only advertises relay-side NIPs.
        let mut cfg = Config::default();
        cfg.relay.enabled_nips = vec![1, 2, 50];
        assert_eq!(cfg.effective_supported_nips(&access), vec![1, 50]);
    }

    #[test]
    fn disabled_nips_are_removed() {
        let mut cfg = Config::default();
        cfg.relay.disabled_nips = vec![11, 50];
        let access = AccessControl::default();
        assert!(!cfg.effective_supported_nips(&access).contains(&11));
        assert!(!cfg.nip_enabled(50));
        assert!(cfg.nip_enabled(1));
    }

    #[test]
    fn blocked_or_ephemeral_rejected_kinds_drop_their_nip() {
        // Blocking every kind a NIP defines must drop that NIP from the
        // advertisement.
        let cfg = Config::default();
        let access = AccessControl {
            blocked_kinds: vec![5], // NIP-09 (deletion)
            ..Default::default()
        };
        let nips = cfg.effective_supported_nips(&access);
        assert!(
            !nips.contains(&9),
            "NIP-09 must not be advertised when kind 5 is blocked"
        );
        assert!(nips.contains(&1));

        // Blocking only ONE of a NIP's many kinds keeps it advertised
        // (any accepted kind keeps the NIP).
        let mut cfg = Config::default();
        cfg.relay.private_key = "11".repeat(32);
        let access = AccessControl {
            blocked_kinds: vec![9000], // one NIP-29 group kind
            ..Default::default()
        };
        let nips = cfg.effective_supported_nips(&access);
        assert!(
            nips.contains(&29),
            "NIP-29 must stay advertised when only kind 9000 is blocked"
        );

        // reject_ephemeral with a non-exempt ephemeral kind drops NIP-42/98.
        let mut cfg = Config::default();
        cfg.relay.reject_ephemeral = true;
        let access = AccessControl::default();
        let nips = cfg.effective_supported_nips(&access);
        assert!(
            nips.contains(&42),
            "NIP-42 AUTH kind is exempt and still advertised"
        );
        assert!(
            nips.contains(&98),
            "NIP-98 HTTP auth kind is exempt and still advertised"
        );

        // Allowing only a subset still advertises the NIP (any accepted kind).
        let mut cfg = Config::default();
        cfg.relay.private_key = "11".repeat(32);
        let access = AccessControl {
            allowed_kinds: vec![1, 9000, 28936, 24242, 22242],
            ..Default::default()
        };
        let nips = cfg.effective_supported_nips(&access);
        assert!(nips.contains(&1), "kind 1 is allowed -> NIP-01 advertised");
        assert!(
            nips.contains(&29),
            "group kinds 9000/28936 are allowed -> NIP-29 advertised"
        );
        assert!(nips.contains(&42), "22242 allowed -> NIP-42 advertised");
        assert!(
            nips.contains(&40),
            "NIP-40 (no kinds) is always advertised when enabled"
        );
    }

    #[test]
    fn auth_nips_survive_the_publish_kind_lists() {
        // NIP-42 AUTH events are client messages verified by the AUTH
        // handler, and NIP-98 is verified from the HTTP Authorization
        // header: neither passes through the publish kind allow/block
        // lists. A restrictive `allowed_kinds` must not hide auth support
        // (with `auth_required` that would read as "auth required, auth
        // unsupported").
        let cfg = Config::default();
        let access = AccessControl {
            allowed_kinds: vec![1],
            ..Default::default()
        };
        let nips = cfg.effective_supported_nips(&access);
        assert!(nips.contains(&42), "NIP-42 must stay advertised");
        assert!(nips.contains(&98), "NIP-98 must stay advertised");
        // The block list only gates publishable kinds as well.
        let access = AccessControl {
            blocked_kinds: vec![22242, 27235],
            ..Default::default()
        };
        let nips = cfg.effective_supported_nips(&access);
        assert!(
            nips.contains(&42),
            "blocking kind 22242 must not hide NIP-42"
        );
        assert!(
            nips.contains(&98),
            "blocking kind 27235 must not hide NIP-98"
        );
        // Explicitly disabling the NIP still hides it (restart reload).
        let mut cfg = Config::default();
        cfg.relay.disabled_nips = vec![42, 98];
        let nips = cfg.effective_supported_nips(&AccessControl::default());
        assert!(!nips.contains(&42), "disabled_nips still hides NIP-42");
        assert!(!nips.contains(&98), "disabled_nips still hides NIP-98");
    }

    #[test]
    fn advertised_client_nips_track_their_kinds() {
        // A relay key keeps NIP-66 (key-dependent) advertised so its kind
        // filter is actually exercised below.
        let mut cfg = Config::default();
        cfg.relay.private_key = "11".repeat(32);
        // Each advertised client-side NIP is dropped when all its kinds are
        // blocked.
        for (nip, kinds) in [
            (17, &[14u64, 15, 1059, 21059, 10050][..]),
            (22, &[1111][..]),
            (32, &[1985][..]),
            (46, &[24133][..]),
            (47, &[23194, 23195, 13194][..]),
            (57, &[9734, 9735][..]),
            (59, &[1059, 21059, 13][..]),
            (65, &[10002][..]),
            (66, &[30166, 10166][..]),
            (78, &[78, 30078][..]),
            (84, &[9802][..]),
            (85, &[30382, 30383, 30384, 30385, 10040][..]),
            (87, &[38000, 38172, 38173][..]),
            (88, &[1018, 1068][..]),
            (94, &[1063][..]),
        ] {
            let access = AccessControl {
                blocked_kinds: kinds.to_vec(),
                ..Default::default()
            };
            let nips = cfg.effective_supported_nips(&access);
            assert!(
                !nips.contains(&nip),
                "NIP-{nip} must not be advertised when all its kinds are blocked"
            );
        }
        // NIP-34: enabled via `enable_git`, and dropped when every git kind
        // is blocked.
        let mut cfg = Config::default();
        cfg.relay.enabled_git = true;
        let access = AccessControl {
            blocked_kinds: vec![
                1617, 1618, 1619, 1621, 1622, 1630, 1631, 1632, 1633, 30617, 30618,
            ],
            ..Default::default()
        };
        assert!(
            !cfg.effective_supported_nips(&access).contains(&34),
            "NIP-34 must not be advertised when all git kinds are blocked"
        );
        // reject_ephemeral keeps the exempt ephemeral kinds of NIP-46/47 and
        // the regular kinds of NIP-17 (only 1059 is rejected).
        let mut cfg = Config::default();
        cfg.relay.reject_ephemeral = true;
        let access = AccessControl::default();
        let nips = cfg.effective_supported_nips(&access);
        assert!(
            nips.contains(&46),
            "NIP-46 (exempt) stays with reject_ephemeral"
        );
        assert!(
            nips.contains(&47),
            "NIP-47 (exempt) stays with reject_ephemeral"
        );
        assert!(nips.contains(&17), "NIP-17 stays via kinds 14/15");
        assert!(nips.contains(&59), "NIP-59 stays via kind 1059/21059");
        assert!(nips.contains(&22), "NIP-22 stays via kind 1111");
        // NIP-65/78 are replaceable/addressable: never dropped by reject_ephemeral.
        assert!(nips.contains(&65));
        assert!(nips.contains(&78));
    }

    #[test]
    fn auxiliary_kinds_do_not_advertise_broken_private_or_wallet_nips() {
        // L-15: the any-kind rule advertised NIP-17/59 with the gift wrap
        // blocked (only the seal/file-message kind survived) and NIP-47
        // with request/response blocked (only wallet info survived).
        let cfg = Config::default();
        let access = AccessControl {
            blocked_kinds: vec![1059, 21059],
            ..Default::default()
        };
        let nips = cfg.effective_supported_nips(&access);
        assert!(
            !nips.contains(&17),
            "NIP-17 needs the gift wrap, not just kinds 14/15/13"
        );
        assert!(
            !nips.contains(&59),
            "NIP-59 needs the gift wrap, not just kind 13"
        );

        let access = AccessControl {
            blocked_kinds: vec![23194, 23195],
            ..Default::default()
        };
        let nips = cfg.effective_supported_nips(&access);
        assert!(
            !nips.contains(&47),
            "NIP-47 needs request+response, not just kind 13194"
        );

        // Blocking only auxiliary/interior kinds leaves the wire flow
        // usable: 14/13 never reach the relay and 15/10050/21059/13194 are
        // optional.
        let access = AccessControl {
            blocked_kinds: vec![13, 14, 15, 10050, 21059, 13194],
            ..Default::default()
        };
        let nips = cfg.effective_supported_nips(&access);
        assert!(nips.contains(&17), "NIP-17 still has the gift wrap");
        assert!(nips.contains(&47), "NIP-47 still has request+response");
        assert!(nips.contains(&59), "NIP-59 still has the gift wrap");

        // An allowlist that only carries auxiliary kinds must not advertise
        // a flow whose wire kind is missing.
        let access = AccessControl {
            allowed_kinds: vec![13, 14, 15, 10050, 21059, 13194],
            ..Default::default()
        };
        let nips = cfg.effective_supported_nips(&access);
        assert!(!nips.contains(&17));
        assert!(!nips.contains(&47));
        assert!(!nips.contains(&59));
    }

    #[test]
    fn access_control() {
        let mut ac = AccessControl::default();
        ac.blocked_pubkeys.push(("bad".into(), String::new()));
        assert!(!ac.allows_pubkey("bad"));
        assert!(ac.allows_pubkey("good"));
        ac.blocked_kinds.push(5);
        assert!(!ac.allows_kind(5));
        assert!(ac.allows_kind(1));
    }

    #[test]
    fn access_entries_accept_legacy_and_pairs() {
        // The persisted JSON and the TOML [access] section may carry the
        // legacy plain-string form; reading it must not fail (the entries
        // get an empty reason).
        let legacy = AccessControl {
            blocked_pubkeys: vec![("aa".repeat(32), String::new())],
            allowed_pubkeys: Vec::new(),
            blocked_kinds: vec![],
            allowed_kinds: vec![],
            blocked_ips: vec![("203.0.113.9".into(), String::new())].into(),
            restrict_relay: false,
            method_grants: Default::default(),
        };
        let json = serde_json::to_string(&legacy).unwrap();
        // Simulate the pre-reason persisted document.
        let old_json = r#"{"blocked_pubkeys":["REPL"],"allowed_pubkeys":[],"blocked_kinds":[],"allowed_kinds":[],"blocked_ips":["203.0.113.9"]}"#;
        let old_json = old_json.replace("REPL", &"aa".repeat(32));
        let parsed: AccessControl = serde_json::from_str(&old_json).expect("legacy JSON reads");
        // The pubkey lists are skipped from the config/blob and now live in
        // the database under their own key (migrated at startup); reading
        // the legacy document must still succeed, dropping the entries.
        assert!(
            parsed.blocked_pubkeys.is_empty(),
            "pubkey lists are not config state"
        );
        assert!(parsed.allowed_pubkeys.is_empty());
        assert_eq!(parsed.blocked_ips.entries()[0].0, "203.0.113.9");
        // The current format round-trips with its reasons.
        let with_reason = AccessControl {
            blocked_pubkeys: vec![("bb".repeat(32), "spam".to_string())],
            ..Default::default()
        };
        let raw = serde_json::to_string(&with_reason).unwrap();
        let parsed: AccessControl = serde_json::from_str(&raw).unwrap();
        // Serialization skips the pubkey lists: they live in LMDB.
        assert!(parsed.blocked_pubkeys.is_empty());
        assert!(parsed.allowed_pubkeys.is_empty());
        let _ = json;
    }

    #[test]
    fn allows_pubkey_respects_restrict_relay_and_deny() {
        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        let mut access = AccessControl::default();
        // Default (restrict_relay = false): everyone may publish.
        assert!(access.allows_pubkey(&a));
        assert!(access.allows_pubkey(&b));
        // A denied pubkey is rejected even without restrict_relay.
        access.blocked_pubkeys.push((b.clone(), String::new()));
        assert!(access.allows_pubkey(&a));
        assert!(!access.allows_pubkey(&b));
        // restrict_relay = true: only the allow list may publish.
        access.restrict_relay = true;
        assert!(
            !access.allows_pubkey(&a),
            "empty allow list locks everyone out"
        );
        access.allowed_pubkeys.push((a.clone(), String::new()));
        assert!(access.allows_pubkey(&a));
        assert!(!access.allows_pubkey(&b), "denied wins even when allowed");
    }

    #[test]
    fn allows_pubkey_ignores_hex_case() {
        // Operators may register uppercase hex (NIP-86 accepts any hex
        // case); events on the wire carry lowercase. Both directions must
        // match or a deny entry fails open.
        let mut access = AccessControl::default();
        access
            .blocked_pubkeys
            .push(("BB".repeat(32), String::new()));
        assert!(!access.allows_pubkey(&"bb".repeat(32)));
        access.restrict_relay = true;
        access
            .allowed_pubkeys
            .push(("AA".repeat(32), String::new()));
        assert!(access.allows_pubkey(&"aa".repeat(32)));
    }

    #[test]
    fn validation_accepts_defaults() {
        assert!(Config::default().validate().is_ok());
        assert!(
            !Config::default().relay.enabled_buzz,
            "the Buzz compatibility layer must be opt-in"
        );
    }

    #[test]
    fn blossom_brotli_defaults_and_bounds_are_validated() {
        let cfg = Config::default();
        assert!(cfg.blossom.brotli, "Brotli is enabled by default");
        assert_eq!(cfg.blossom.brotli_max_bytes, 8 * 1024 * 1024);

        let mut cfg = Config::default();
        cfg.blossom.brotli_max_bytes = 0;
        assert!(cfg.validate().is_err(), "a zero cap is invalid");
        cfg.blossom.brotli_max_bytes = 64 * 1024 * 1024;
        assert!(cfg.validate().is_ok(), "the 64 MiB bound is accepted");
        cfg.blossom.brotli_max_bytes = 64 * 1024 * 1024 + 1;
        assert!(cfg.validate().is_err(), "an oversized cap is rejected");
    }

    #[test]
    fn socket_send_buffer_bounds_are_validated() {
        // 0 means kernel autotuning; an explicit value must stay within the
        // same 4 MiB cap as the receive buffer.
        let mut cfg = Config::default();
        cfg.limits.socket_send_buffer_kb = 0;
        assert!(cfg.validate().is_ok());
        cfg.limits.socket_send_buffer_kb = 4096;
        assert!(cfg.validate().is_ok());
        cfg.limits.socket_send_buffer_kb = 4097;
        assert!(
            cfg.validate().is_err(),
            "an oversized send buffer must be rejected"
        );
    }

    #[test]
    fn secret_env_overrides_win_and_ignore_empty_values() {
        let mut cfg = Config::default();
        cfg.relay.private_key = "aa".repeat(32);
        cfg.rpc.management_token = "from-file".into();
        cfg.apply_secret_env_overrides(|key| match key {
            "NOSTRFY_RELAY_PRIVATE_KEY" => Some(format!("  {}  ", "bb".repeat(32))),
            "NOSTRFY_RPC_MANAGEMENT_TOKEN" => Some("   ".into()),
            _ => None,
        });
        assert_eq!(cfg.relay.private_key, "bb".repeat(32));
        assert_eq!(
            cfg.rpc.management_token, "from-file",
            "an empty env value must not clear the file value"
        );
    }

    #[test]
    fn livekit_url_requires_tls_off_loopback() {
        let mut cfg = Config::default();
        cfg.relay.livekit_api_key = "key".into();
        cfg.relay.livekit_api_secret = "secret".into();
        cfg.relay.livekit_url = "wss://livekit.example.com".into();
        assert!(cfg.validate().is_ok());
        cfg.relay.livekit_url = "ws://127.0.0.1:7880".into();
        assert!(cfg.validate().is_ok(), "loopback plain ws stays usable");
        cfg.relay.livekit_url = "ws://livekit.example.com".into();
        assert!(
            cfg.validate().unwrap_err().to_string().contains("wss://"),
            "a non-loopback ws:// URL must be rejected"
        );
    }

    #[test]
    fn validation_rejects_bad_keys() {
        let mut cfg = Config::default();
        cfg.relay.pubkey = "zz".repeat(32);
        assert!(cfg.validate().is_err(), "pubkey must be hex");
        cfg.relay.pubkey = "aa".repeat(31); // 62 chars
        assert!(cfg.validate().is_err(), "pubkey must be 32 bytes");
        cfg.relay.private_key = "gg".repeat(32);
        assert!(cfg.validate().is_err(), "secret key must be valid hex");
        cfg.relay.private_key = "00".repeat(32); // 0 is not on the curve
        assert!(
            cfg.validate().is_err(),
            "secret key must be on the secp256k1 curve"
        );
    }

    #[test]
    fn validation_rejects_port_collision_and_map_layout() {
        let mut cfg = Config::default();
        cfg.server.port = 8080;
        cfg.database.map_size = 1024 * 1024;
        cfg.database.max_map_size = 512 * 1024;
        assert!(
            cfg.validate().is_err(),
            "map_size must not exceed map_max_size"
        );
    }

    #[test]
    fn validation_rejects_a_db_buffer_size_at_the_ws_write_bound() {
        // The WebSocket stack asserts `max_write_buffer_size >
        // write_buffer_size` on every upgrade: a `db_buffer_size` at or
        // above the derived bound must be rejected at load time instead of
        // panicking every upgrade.
        let mut cfg = Config::default();
        let bound = cfg.ws_max_write_buffer_bytes();
        assert!(
            cfg.validate().is_ok(),
            "the default buffer is far below the bound"
        );
        cfg.database.db_buffer_size = bound - 1;
        assert!(cfg.validate().is_ok(), "one byte below the bound is usable");
        cfg.database.db_buffer_size = bound;
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("database.db_buffer_size"),
            "the error must name the field: {err}"
        );
        // The bound follows the message/negentropy limits: with a smaller
        // `max_neg_items` it drops to `max_ws_message_bytes`.
        let mut small = Config::default();
        small.limits.max_ws_message_bytes = 1 << 20;
        small.limits.max_neg_items = 1_000;
        small.database.db_buffer_size = small.ws_max_write_buffer_bytes();
        assert!(
            small.validate().is_err(),
            "the bound must track the configured limits"
        );
    }

    #[test]
    fn validation_rejects_an_unusable_live_buffer() {
        // Above the hard ceiling the bounded live channel panics at startup
        // (tokio's semaphore permit assert): `check` must reject the value
        // first.
        let mut cfg = Config::default();
        assert!(cfg.validate().is_ok());
        cfg.limits.live_buffer = i64::MAX as usize;
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("limits.live_buffer"), "{err}");
        cfg.limits.live_buffer = Config::LIVE_BUFFER_CEILING;
        assert!(cfg.validate().is_ok(), "the ceiling itself is usable");
        cfg.limits.live_buffer = Config::LIVE_BUFFER_CEILING + 1;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validation_rejects_hosts_with_invalid_characters() {
        let mut cfg = Config::default();
        // Valid hosts pass: a DNS name, an IPv6 literal, an underscore,
        // on both split hosts.
        for (host, name) in [
            ("api.example.com", "server.api_host"),
            ("[::1]", "server.api_host"),
            ("my_host", "server.api_host"),
            ("media.example.com", "blossom.host"),
            ("[::1]", "blossom.host"),
        ] {
            if name == "server.api_host" {
                cfg.server.api_host = host.into();
            } else {
                cfg.blossom.host = host.into();
            }
            assert!(cfg.validate().is_ok(), "{host} must be valid");
        }
        cfg.server.api_host = String::new();
        cfg.blossom.host = String::new();
        // Whitespace-only values are rejected too: the runtime treats
        // them as non-empty and would block every API path (silent 404).
        cfg.server.api_host = "   ".into();
        assert!(
            cfg.validate().is_err(),
            "whitespace-only api_host must be rejected"
        );
        cfg.server.api_host = String::new();
        cfg.blossom.host = " ".into();
        assert!(
            cfg.validate().is_err(),
            "whitespace-only blossom.host must be rejected"
        );
        cfg.blossom.host = String::new();
        // Whitespace (a silent 404 for the whole API), a scheme, a path
        // and a port are all rejected — including bare brackets, which
        // normalize to an empty host that no request can match.
        for bad in [
            "api host",
            "api.example.com ",
            "\tapi.example.com",
            "https://api.x",
            "api.x/",
            "api.x:8080",
            "[::1]:8080",
            "::1",
            "[]",
            "[",
            "]",
        ] {
            cfg.server.api_host = bad.into();
            assert!(
                cfg.validate().is_err(),
                "{bad:?} must be rejected as an api_host"
            );
            cfg.server.api_host = String::new();
            cfg.blossom.host = bad.into();
            assert!(
                cfg.validate().is_err(),
                "{bad:?} must be rejected as a blossom.host"
            );
            cfg.blossom.host = String::new();
        }
    }

    #[test]
    fn validation_treats_trailing_dot_hosts_as_equal() {
        // A trailing DNS dot names the same host: `api_host` and
        // `blossom.host` differing only by it would split nothing, so
        // they must be rejected as duplicates like identical spellings.
        let mut cfg = Config::default();
        cfg.server.api_host = "api.example.com".into();
        cfg.blossom.host = "api.example.com.".into();
        assert!(
            cfg.validate().is_err(),
            "dot-suffixed duplicates must be rejected"
        );
        cfg.blossom.host = "media.example.com.".into();
        assert!(
            cfg.validate().is_ok(),
            "distinct hosts stay valid with or without the dot"
        );
    }

    #[test]
    fn validation_rejects_bad_ws_paths() {
        let mut cfg = Config::default();
        assert!(cfg.validate().is_ok(), "default ws_paths is valid");
        for value in ["root", "inbox-outbox", "all"] {
            cfg.server.ws_paths = value.into();
            assert!(cfg.validate().is_ok(), "{value} must be valid");
        }
        cfg.server.ws_paths = "inbox".into();
        assert!(cfg.validate().is_err(), "unknown ws_paths must be rejected");
    }

    #[test]
    fn validation_rejects_bad_inbox_write_policy() {
        let mut cfg = Config::default();
        assert!(
            cfg.validate().is_ok(),
            "default inbox_write_policy is valid"
        );
        for value in ["any", "relay"] {
            cfg.server.inbox_write_policy = value.into();
            assert!(cfg.validate().is_ok(), "{value} must be valid");
        }
        cfg.server.inbox_write_policy = "any_p".into();
        assert!(
            cfg.validate().is_err(),
            "unknown inbox_write_policy must be rejected"
        );
    }

    #[test]
    fn validation_rejects_bad_outbox_write_policy() {
        let mut cfg = Config::default();
        assert!(
            cfg.validate().is_ok(),
            "default outbox_write_policy is valid"
        );
        for value in ["any", "relay"] {
            cfg.server.outbox_write_policy = value.into();
            assert!(cfg.validate().is_ok(), "{value} must be valid");
        }
        cfg.server.outbox_write_policy = "any_p".into();
        assert!(
            cfg.validate().is_err(),
            "unknown outbox_write_policy must be rejected"
        );
    }

    #[test]
    fn validation_rejects_bad_trusted_proxies() {
        let mut cfg = Config::default();
        assert!(
            cfg.server.trusted_proxies.is_empty(),
            "default must trust no proxy"
        );
        assert!(cfg.validate().is_ok());
        for value in [
            "127.0.0.1",
            "127.0.0.1/32",
            "10.0.0.0/8",
            "::1",
            "2001:db8::/32",
        ] {
            cfg.server.trusted_proxies = vec![value.into()];
            assert!(cfg.validate().is_ok(), "{value} must be valid");
        }
        for bad in [
            "",
            "not-an-ip",
            "10.0.0.0/33",
            "2001:db8::/129",
            "0.0.0.0/0",
            "::/0",
        ] {
            cfg.server.trusted_proxies = vec![bad.into()];
            assert!(
                cfg.validate().is_err(),
                "{bad:?} must be rejected as a trusted proxy"
            );
        }
        // A wildcard entry smuggled next to a valid one is still rejected.
        cfg.server.trusted_proxies = vec!["127.0.0.1/32".into(), "0.0.0.0/0".into()];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn relay_reject_ephemeral_defaults_and_parses() {
        let cfg = Config::default();
        assert!(!cfg.relay.reject_ephemeral, "default must be false");
        assert!(cfg.validate().is_ok());

        let toml_true = "[relay]\nreject_ephemeral = true\n";
        let parsed: Config = toml::from_str(toml_true).expect("must parse true");
        assert!(parsed.relay.reject_ephemeral);

        let toml_false = "[relay]\nreject_ephemeral = false\n";
        let parsed: Config = toml::from_str(toml_false).expect("must parse false");
        assert!(!parsed.relay.reject_ephemeral);

        // Missing key defaults to false via #[serde(default)]
        let parsed: Config = toml::from_str("").expect("empty must parse");
        assert!(!parsed.relay.reject_ephemeral);
    }

    #[test]
    fn blocked_ips_preparse_normalizes_dedups_and_removes() {
        use std::net::IpAddr;
        let mut list = BlockedIps::default();
        list.push("::ffff:127.0.0.1".into(), "mapped".into());
        assert!(list.blocks("127.0.0.1".parse().unwrap()));
        // An equivalent spelling must not add a second entry.
        list.push("127.0.0.1".into(), "again".into());
        assert_eq!(list.entries().len(), 1);
        list.push("0:0:0:0:0:0:0:1".into(), "v6".into());
        assert!(list.blocks("::1".parse().unwrap()));
        list.remove("::1".parse().unwrap());
        assert!(!list.blocks("::1".parse().unwrap()));
        assert_eq!(list.entries().len(), 1);
        // Deserialization builds the lookup set (no separate refresh call).
        let parsed: BlockedIps = serde_json::from_str(r#"[["203.0.113.9","x"]]"#).unwrap();
        assert!(parsed.blocks("203.0.113.9".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn validation_rejects_bad_access_entries() {
        let mut cfg = Config::default();
        cfg.access.blocked_ips = vec![("not-an-ip".into(), String::new())].into();
        assert!(cfg.validate().is_err(), "blocked IPs must parse");
    }

    #[test]
    fn access_ops_merge_concurrent_daemon_and_cli_edits() {
        // The op log merges a daemon mutation with a concurrent CLI write
        // instead of overwriting it: daemon bans X while the CLI bans Y.
        let baseline = AccessControl::default();
        let mut persisted = baseline.clone();
        persisted.blocked_pubkeys.push(("y".into(), String::new()));
        let mut inmem = baseline.clone();
        apply_access_op(
            &mut inmem,
            &AccessOp::BanPubkey {
                pubkey: "x".into(),
                reason: "spam".into(),
                insensitive: true,
            },
        );
        // The persist replays the daemon op onto the freshly reloaded
        // persisted state (not onto the stale snapshot).
        let mut merged = persisted.clone();
        apply_access_op(
            &mut merged,
            &AccessOp::BanPubkey {
                pubkey: "x".into(),
                reason: "spam".into(),
                insensitive: true,
            },
        );
        assert!(
            merged.blocked_pubkeys.iter().any(|(p, _)| p == "x"),
            "the daemon ban must survive"
        );
        assert!(
            merged.blocked_pubkeys.iter().any(|(p, _)| p == "y"),
            "the concurrent CLI ban must survive (no overwrite)"
        );
    }

    #[test]
    fn access_ops_honor_removals_without_resurrecting() {
        // A daemon unban drops the entry even though the persisted state
        // still carries it (the CLI did not touch it).
        let mut base = AccessControl::default();
        base.blocked_pubkeys.push(("x".into(), String::new()));
        let mut inmem = base.clone();
        apply_access_op(
            &mut inmem,
            &AccessOp::UnbanPubkey {
                pubkey: "x".into(),
                insensitive: true,
            },
        );
        let mut merged = base.clone();
        apply_access_op(
            &mut merged,
            &AccessOp::UnbanPubkey {
                pubkey: "x".into(),
                insensitive: true,
            },
        );
        assert!(
            merged.blocked_pubkeys.is_empty(),
            "the unban must hold against an unchanged persisted state"
        );
        // A CLI removal the daemon never saw stays removed after a daemon
        // op on another entry (no resurrection of unknown entries).
        let mut persisted = base.clone();
        persisted.blocked_pubkeys.clear();
        let mut merged = persisted.clone();
        apply_access_op(
            &mut merged,
            &AccessOp::BanPubkey {
                pubkey: "y".into(),
                reason: String::new(),
                insensitive: true,
            },
        );
        assert!(
            !merged.blocked_pubkeys.iter().any(|(p, _)| p == "x"),
            "a CLI-removed entry must not come back"
        );
        assert!(merged.blocked_pubkeys.iter().any(|(p, _)| p == "y"));
    }

    #[test]
    fn ban_pubkey_removes_pubkey_from_allow_list() {
        // NIP-86 `banpubkey`: "Should automatically remove the pubkey
        // from the allow list" — otherwise an unban would silently
        // restore publishing rights on a `restrict_relay` relay.
        let mut state = AccessControl {
            restrict_relay: true,
            ..Default::default()
        };
        apply_access_op(
            &mut state,
            &AccessOp::AllowPubkey {
                pubkey: "a".into(),
                reason: String::new(),
                insensitive: true,
            },
        );
        assert!(state.allows_pubkey("a"));
        apply_access_op(
            &mut state,
            &AccessOp::BanPubkey {
                pubkey: "a".into(),
                reason: "spam".into(),
                insensitive: true,
            },
        );
        assert!(
            !state.allowed_pubkeys.iter().any(|(p, _)| p == "a"),
            "a ban must drop the allow-list entry"
        );
        assert!(!state.allows_pubkey("a"));
        apply_access_op(
            &mut state,
            &AccessOp::UnbanPubkey {
                pubkey: "a".into(),
                insensitive: true,
            },
        );
        assert!(
            !state.allows_pubkey("a"),
            "an unban must not restore allow-list membership the ban removed"
        );
    }

    #[test]
    fn allow_and_block_ip_update_existing_reasons() {
        let mut state = AccessControl::default();
        apply_access_op(
            &mut state,
            &AccessOp::AllowPubkey {
                pubkey: "a".into(),
                reason: "first".into(),
                insensitive: true,
            },
        );
        apply_access_op(
            &mut state,
            &AccessOp::AllowPubkey {
                pubkey: "A".into(),
                reason: "second".into(),
                insensitive: true,
            },
        );
        assert_eq!(
            state.allowed_pubkeys.len(),
            1,
            "an equivalent spelling must not duplicate the entry"
        );
        assert_eq!(state.allowed_pubkeys[0].1, "second");

        apply_access_op(
            &mut state,
            &AccessOp::BlockIp {
                ip: "127.0.0.1".parse().unwrap(),
                reason: "first".into(),
            },
        );
        apply_access_op(
            &mut state,
            &AccessOp::BlockIp {
                ip: "::ffff:127.0.0.1".parse().unwrap(),
                reason: "second".into(),
            },
        );
        assert_eq!(
            state.blocked_ips.entries().len(),
            1,
            "an equivalent address must not duplicate the entry"
        );
        assert_eq!(state.blocked_ips.entries()[0].1, "second");
    }

    #[test]
    fn access_ops_are_idempotent_for_reload_replay() {
        // Reload replays unpersisted ops onto the persisted state, and a
        // later persist replays them again: every op must be a fixed point.
        let mut state = AccessControl::default();
        let ops = vec![
            AccessOp::BanPubkey {
                pubkey: "a".into(),
                reason: "r".into(),
                insensitive: true,
            },
            AccessOp::AllowPubkey {
                pubkey: "b".into(),
                reason: String::new(),
                insensitive: false,
            },
            AccessOp::DenyKind { kind: 4 },
            AccessOp::BlockIp {
                ip: "203.0.113.7".parse().unwrap(),
                reason: String::new(),
            },
            AccessOp::GrantMethod {
                pubkey: "c".into(),
                method: "banevent".into(),
            },
            AccessOp::UngrantMethod {
                pubkey: "c".into(),
                method: "allowevent".into(),
            },
        ];
        for op in &ops {
            apply_access_op(&mut state, op);
        }
        let once = state.clone();
        for op in &ops {
            apply_access_op(&mut state, op);
        }
        assert_eq!(state.blocked_pubkeys, once.blocked_pubkeys);
        assert_eq!(state.allowed_pubkeys, once.allowed_pubkeys);
        assert_eq!(state.blocked_kinds, once.blocked_kinds);
        assert_eq!(state.blocked_ips.entries(), once.blocked_ips.entries());
        assert_eq!(state.method_grants, once.method_grants);
    }

    #[test]
    fn loose_config_permissions_warn_only_with_secrets() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "nostrfy-config-perms-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nostrfy.toml");
        std::fs::write(
            &path,
            format!("[relay]\nprivate_key = \"{}\"\n", "11".repeat(32)),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let cfg = Config::load(&path).unwrap();
        let warning = Config::loose_config_permissions_warning(&path, &cfg)
            .expect("a secret-bearing 0644 config must warn");
        assert!(warning.contains("0644"), "{warning}");
        assert!(warning.contains("chmod 600"), "{warning}");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            Config::loose_config_permissions_warning(&path, &cfg).is_none(),
            "0600 is the expected mode"
        );

        // A loose mode without secrets is not the warning's target.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            Config::loose_config_permissions_warning(&path, &Config::default()).is_none(),
            "no secrets, no warning"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_seed_grants_drop_admin_only_methods() {
        // `assignmethod` only accepts GRANTABLE_METHODS; the config seed
        // must enforce the same rule instead of letting a first run write
        // an admin-only method into the persisted grant map.
        let mut cfg = Config::default();
        let pk = "aa".repeat(32);
        cfg.access.method_grants.insert(
            pk.clone(),
            vec![
                "banpubkey".into(),
                "createclaim".into(),
                "no-such-method".into(),
            ],
        );
        assert!(cfg.validate().is_ok(), "validation warns, it does not fail");
        cfg.access.retain_grantable_methods();
        assert_eq!(
            cfg.access.method_grants[&pk],
            vec!["banpubkey".to_string()],
            "the in-memory seed must match what is persisted"
        );
        let ops = access_seed_ops(&cfg.access);
        let grants: Vec<(&str, &str)> = ops
            .iter()
            .filter_map(|op| match op {
                AccessOp::GrantMethod { pubkey, method } => {
                    Some((pubkey.as_str(), method.as_str()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            grants,
            vec![(pk.as_str(), "banpubkey")],
            "only the grantable method may be seeded"
        );
    }

    #[test]
    fn config_seed_grants_normalize_npub_and_case() {
        // AUD-28: an npub/uppercase key in the config must be normalized to
        // lowercase hex, not left in the map as a silently inert entry.
        let npub = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6";
        let expected = match crate::nips::nip19::parse_nip19(npub).unwrap() {
            crate::nips::nip19::Nip19Entity::Pubkey(bytes) => hex::encode(bytes),
            _ => panic!("npub must decode to a pubkey"),
        };
        let mut cfg = Config::default();
        cfg.access
            .method_grants
            .insert(npub.into(), vec!["banpubkey".into(), "banpubkey".into()]);
        cfg.access.method_grants.insert(
            expected.to_ascii_uppercase(),
            vec!["banpubkey".into(), "createclaim".into()],
        );
        assert!(cfg.validate().is_ok());
        cfg.access.retain_grantable_methods();
        assert_eq!(cfg.access.method_grants.len(), 1);
        assert_eq!(
            cfg.access.method_grants[&expected],
            vec!["banpubkey".to_string()],
            "npub/uppercase keys merge under canonical lowercase hex; admin-only methods drop"
        );
        assert!(cfg.access.grants_method(&expected, "banpubkey"));

        let mut bad = Config::default();
        bad.access
            .method_grants
            .insert("not-a-pubkey".into(), vec!["banpubkey".into()]);
        assert!(
            bad.validate().is_ok(),
            "a malformed grant key must not block startup; it is dropped"
        );
        bad.access.retain_grantable_methods();
        assert!(
            bad.access.method_grants.is_empty(),
            "the invalid grant key must be dropped, never granted"
        );
    }

    #[test]
    fn method_grants_match_case_insensitively_and_deduplicate() {
        // Entries are stored lowercase; the check is case-insensitive and
        // replays converge (no duplicate method entries).
        let mut state = AccessControl::default();
        let pk = "aa".repeat(32);
        apply_access_op(
            &mut state,
            &AccessOp::GrantMethod {
                pubkey: pk.to_ascii_uppercase(),
                method: "banevent".into(),
            },
        );
        assert!(state.grants_method(&pk, "banevent"));
        assert!(state.grants_method(&pk.to_ascii_uppercase(), "banevent"));
        assert!(!state.grants_method(&pk, "allowevent"));
        apply_access_op(
            &mut state,
            &AccessOp::GrantMethod {
                pubkey: pk.clone(),
                method: "banevent".into(),
            },
        );
        assert_eq!(state.method_grants[&pk].len(), 1, "no duplicate grants");
        apply_access_op(
            &mut state,
            &AccessOp::UngrantMethod {
                pubkey: pk.to_ascii_uppercase(),
                method: "banevent".into(),
            },
        );
        assert!(!state.grants_method(&pk, "banevent"));
        assert!(
            !state.method_grants.contains_key(&pk),
            "empty grant entries are pruned"
        );
    }

    #[test]
    fn enabled_nip78_auth_defaults_parses_and_requires_nip42() {
        let cfg = Config::default();
        assert!(
            cfg.relay.enabled_nip78_auth,
            "default must be true (spec-conformant private NIP-78)"
        );
        assert!(cfg.validate().is_ok());

        let parsed: Config =
            toml::from_str("[relay]\nenabled_nip78_auth = false\n").expect("must parse false");
        assert!(!parsed.relay.enabled_nip78_auth);

        // Missing key defaults to true via #[serde(default)]
        let parsed: Config = toml::from_str("").expect("empty must parse");
        assert!(parsed.relay.enabled_nip78_auth);

        // The gate needs NIP-42, otherwise nobody can authenticate.
        let mut cfg = Config::default();
        cfg.relay.disabled_nips = vec![42];
        assert!(
            cfg.validate().is_err(),
            "enabled_nip78_auth requires NIP-42 to be enabled"
        );
    }

    #[test]
    fn nip43_with_nip42_disabled_is_legal_but_shadowed() {
        // M15: `validate` stays `Ok` — an open relay without NIP-42 is
        // legitimate, so this can only be a `log::warn`, not a startup
        // error. But the combination still pulls the NIP-70 `-` gate into
        // a corner: leave requests (28936) carry the tag and may only be
        // published by their author's own AUTH, so with NIP-42 off no
        // client can ever satisfy the gate. (The relay's own 13534/33534
        // metadata also carries the tag but stays publicly readable; see
        // `nip70::hidden_from_anonymous`.) The warning names that
        // consequence; this pins that nothing escalates to a hard error.
        let mut cfg = Config::default();
        cfg.relay.enabled_nip78_auth = false;
        cfg.relay.disabled_nips = vec![42];
        assert!(cfg.nip_enabled(43), "NIP-43 is on by default");
        assert!(!cfg.nip_enabled(42));
        assert!(
            cfg.validate().is_ok(),
            "an NIP-43 + NIP-42-disabled relay is legal and must start"
        );
    }

    #[test]
    fn validation_clamps_a_legacy_future_window_instead_of_failing_startup() {
        // NIP-77 uses created_at = u64::MAX as its "infinity" bound: a real
        // event with that timestamp would occupy the unbounded end of every
        // range, so the tolerated future window is capped well below it.
        // Older configs with a larger value must still start; the enforced
        // window is clamped at use (NIP-11 and validate_base).
        let mut cfg = Config::default();
        cfg.limits.max_created_at_future_secs = MAX_CREATED_AT_FUTURE_SECS;
        assert!(
            cfg.validate().is_ok(),
            "the documented ceiling (7 days) must be accepted"
        );
        cfg.limits.max_created_at_future_secs = u64::MAX;
        assert!(
            cfg.validate().is_ok(),
            "a legacy oversized window is clamped, not fatal"
        );
    }

    #[test]
    fn validation_rejects_zero_limits() {
        let mut cfg = Config::default();
        cfg.limits.max_connections = 0;
        assert!(
            cfg.validate().is_err(),
            "max_connections must be at least 1"
        );
        // Content/tag caps of zero would reject every EVENT.
        for set in [
            |c: &mut Config| c.limits.max_content_bytes = 0,
            |c: &mut Config| c.limits.max_tags = 0,
            |c: &mut Config| c.limits.max_tag_value_bytes = 0,
            |c: &mut Config| c.limits.max_sub_id_len = 0,
            |c: &mut Config| c.limits.max_api_queue_msgs = 0,
            |c: &mut Config| c.rpc.max_admin_body_bytes = 0,
            // `relay.max_groups = 0` used to mean "unlimited", which lets
            // group-id churn grow memory without bound: rejected now.
            |c: &mut Config| c.relay.max_groups = 0,
            // The stats writer used to clamp this to 1 silently; the CLI
            // staleness threshold derives from it, so 0 must be rejected.
            |c: &mut Config| c.daemon.stats_interval_secs = 0,
            // 0 backups and an absurd ceiling are both rejected; the
            // rotation loop shifts at most 1000 generations.
            |c: &mut Config| c.daemon.max_log_files = 0,
            |c: &mut Config| c.daemon.max_log_files = 1001,
        ] {
            let mut cfg = Config::default();
            set(&mut cfg);
            assert!(cfg.validate().is_err(), "zero content/tag caps must fail");
        }
        // `max_out_queue_bytes` is the exception: 0 is documented (and
        // implemented) as "unlimited", so it must validate.
        let mut cfg = Config::default();
        cfg.limits.max_out_queue_bytes = 0;
        assert!(
            cfg.validate().is_ok(),
            "max_out_queue_bytes = 0 must mean unlimited, not a validation error"
        );
        // `max_api_fetch = 0` and `max_api_offset = 0` are documented as
        // "no bound" and must stay valid.
        let mut cfg = Config::default();
        cfg.limits.max_api_fetch = 0;
        cfg.limits.max_api_offset = 0;
        assert!(
            cfg.validate().is_ok(),
            "0 must mean no bound for the API caps"
        );
    }

    #[test]
    fn default_api_fetch_covers_the_documented_offset_window() {
        let cfg = Config::default();
        assert!(
            cfg.limits.max_api_fetch > cfg.limits.max_api_offset + cfg.limits.max_api_limit,
            "the default fetch window must serve the largest offset at the largest limit \
             (otherwise the documented offset ceiling is unusable at the default limit)"
        );
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validation_rejects_absurd_hard_ceilings() {
        // `max_neg_items` above the hard ceiling can only be a unit typo
        // (bytes for records): one NEG-OPEN would hold the whole window in
        // memory. Values above the soft sanity bound still validate (warn).
        let mut cfg = Config::default();
        cfg.limits.max_neg_items = 10_000_001;
        assert!(
            cfg.validate().is_err(),
            "max_neg_items beyond the hard ceiling must be rejected"
        );
        cfg.limits.max_neg_items = 1_000_001;
        assert!(
            cfg.validate().is_ok(),
            "a merely large max_neg_items is a warned choice, not an error"
        );
        // Same for the REQ response byte budget.
        let mut cfg = Config::default();
        cfg.limits.max_req_response_bytes = (2usize << 30) as u64 + 1;
        assert!(
            cfg.validate().is_err(),
            "max_req_response_bytes beyond the hard ceiling must be rejected"
        );
        cfg.limits.max_req_response_bytes = 512 << 20;
        assert!(
            cfg.validate().is_ok(),
            "the documented sanity bound itself must validate"
        );
    }

    #[test]
    fn validation_rejects_unknown_blossom_storage_even_when_disabled() {
        let mut cfg = Config::default();
        cfg.blossom.host = String::new();
        cfg.blossom.storage = "bogus".into();
        assert!(
            cfg.validate().is_err(),
            "an unknown storage backend must fail even while disabled"
        );
    }

    #[test]
    fn validation_rejects_upload_bounds_even_when_disabled() {
        // The upload size bounds are validated even while the feature is
        // disabled, so a latent typo does not surface only when the host
        // is enabled later via SIGHUP (when the reload is rejected).
        let mut cfg = Config::default();
        cfg.blossom.host = String::new();
        cfg.blossom.max_upload_bytes = 0;
        assert!(
            cfg.validate().is_err(),
            "a zero upload bound must fail even while disabled"
        );
        cfg.blossom.max_upload_bytes = u32::MAX as usize + 1;
        assert!(
            cfg.validate().is_err(),
            "an oversized upload bound must fail even while disabled"
        );
    }

    #[test]
    fn validation_rejects_empty_s3_region_for_non_r2() {
        fn s3cfg(endpoint: &str) -> Config {
            let mut cfg = Config::default();
            cfg.blossom.host = "media.example.com".into();
            cfg.blossom.storage = "s3".into();
            cfg.blossom.s3_endpoint = endpoint.into();
            cfg.blossom.s3_region = String::new();
            cfg.blossom.s3_bucket = "b".into();
            cfg.blossom.s3_access_key = "k".into();
            cfg.blossom.s3_secret_key = "s".into();
            cfg
        }
        assert!(
            s3cfg("https://s3.amazonaws.com").validate().is_err(),
            "an empty region must fail for AWS-style endpoints"
        );
        assert!(
            s3cfg("https://acct.r2.cloudflarestorage.com")
                .validate()
                .is_ok(),
            "an empty region stays allowed for R2 endpoints"
        );
    }

    #[test]
    fn validation_rejects_plaintext_s3_endpoints() {
        fn s3cfg(endpoint: &str) -> Config {
            let mut cfg = Config::default();
            cfg.blossom.host = "media.example.com".into();
            cfg.blossom.storage = "s3".into();
            cfg.blossom.s3_endpoint = endpoint.into();
            cfg.blossom.s3_region = "us-east-1".into();
            cfg.blossom.s3_bucket = "b".into();
            cfg.blossom.s3_access_key = "k".into();
            cfg.blossom.s3_secret_key = "s".into();
            cfg
        }
        assert!(
            s3cfg("http://s3.example.com").validate().is_err(),
            "plaintext S3 endpoints must be rejected"
        );
        assert!(
            s3cfg("https://s3.example.com").validate().is_ok(),
            "https endpoints are fine"
        );
        assert!(
            s3cfg("http://127.0.0.1:9000").validate().is_ok(),
            "loopback stays usable for a local MinIO"
        );
        assert!(
            s3cfg("http://localhost:9000").validate().is_ok(),
            "localhost stays usable for a local MinIO"
        );
        assert!(
            s3cfg("http://[::1]:9000").validate().is_ok(),
            "bracketed loopback stays usable for a local MinIO"
        );
        for evil in [
            "http://127.0.0.1.evil.com",
            "http://localhost.evil.com/x",
            "http://[::1]evil",
            "http://[::1",
            // The loopback text is userinfo; the real host is evil.example.
            "http://127.0.0.1:9000@evil.example",
            "http://user@127.0.0.1:9000",
            "http://evil.example@127.0.0.1:9000",
            "http://[::1]:9000@evil.example",
        ] {
            assert!(
                s3cfg(evil).validate().is_err(),
                "a loopback-prefixed off-host endpoint must be rejected: {evil}"
            );
        }
    }

    #[test]
    fn nip29_kinds_cover_the_full_moderation_range() {
        let kinds = Config::nip_kinds(29).expect("NIP-29 has kinds");
        for k in [
            9000u64, 9003, 9004, 9006, 9010, 9011, 9020, 9021, 39000, 39005,
        ] {
            assert!(kinds.contains(&k), "NIP-29 kinds must include {k}");
        }
    }

    #[test]
    fn toml_escape_handles_all_control_chars() {
        // U+007F (DEL) and other control characters must be escaped: the
        // toml crate rejects them raw in basic strings.
        for ch in ['\u{0}', '\u{7f}', '\u{1f}'] {
            let escaped = toml_escape(&format!("a{ch}b"));
            assert!(
                !escaped.contains(ch),
                "control character must be escaped, got {escaped:?}"
            );
            assert!(
                toml::from_str::<toml::Value>(&format!("x = \"{escaped}\"")).is_ok(),
                "escaped output must parse as TOML"
            );
        }
        assert_eq!(toml_escape("quote\\backslash"), "quote\\\\backslash");
    }

    #[test]
    fn identity_keys_are_canonicalized() {
        let mut cfg = Config::default();
        cfg.relay.pubkey = format!("  {}  ", "AB".repeat(32));
        cfg.rpc.admin_pubkey = "CD".repeat(32);

        cfg.normalize_identity_keys();

        assert_eq!(cfg.relay.pubkey, "ab".repeat(32));
        assert_eq!(cfg.rpc.admin_pubkey, "cd".repeat(32));
    }
}
