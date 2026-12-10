//! One HTTP/3 connection, driven as a single-coroutine QUIC event loop.
//!
//! ## Why this is not `connection.zig` with a different codec
//!
//! The HTTP/1.1 and HTTP/2 paths share a shape: a `net.Stream`, a
//! `*Io.Reader`/`*Io.Writer` pair, and a request loop that blocks on the read
//! it is waiting for. Everything about that shape assumes the transport is
//! somebody else's problem — the kernel's TCP, and zssl's TLS over it.
//!
//! QUIC is the transport. `h3` is sans-I/O in the same way h2 and zssl are, but
//! what it declines is larger: it opens no socket, reads no clock, draws no
//! randomness and runs no TLS handshake. That means this file owns the loss
//! detector's timer, the acknowledgement schedule, and the deadline arithmetic
//! that decides when to wake — and none of that can sit behind a blocking read,
//! because a connection with nothing to receive still has to *send*: ACKs,
//! probes, retransmissions. A blocked read is a stalled congestion controller.
//!
//! So the loop here is the inversion of `connection.zig`'s. Rather than
//! blocking on a response and pacing between them, it computes the earliest of
//!
//!   * the next request's scheduled send time,
//!   * the QUIC loss/PTO timer,
//!   * the earliest in-flight request's `--timeout`/`--deadline` bound,
//!   * the run's own end,
//!
//! and sleeps in `receiveTimeout` until then. One coroutine per connection,
//! and no locks: unlike the HTTP/2 multiplexed path there is no second
//! coroutine to race with, because the socket read and the pacing wait are the
//! *same* wait.
//!
//! That is also why the numbers should be comparable. Every step the serial
//! path takes — anchoring the schedule, the closed-form offset, the lag gauge,
//! deadline shedding, the coordinated-omission correction measured from
//! `scheduled` rather than from the actual send — means exactly what it means
//! there, and is written here in the same order.
//!
//! ## What it does not do
//!
//! * **One datagram per syscall on the way out.** `flush` calls `socket.send`
//!   once per datagram. The way *in* is batched — see `enableOffload` — but
//!   the two are duals and only one of them is done: segmentation offload on
//!   this endpoint's send side is what would let a peer read a burst per
//!   syscall, and it is also the half that would cut *this* endpoint's own
//!   syscalls. It is not done because the mechanism is the easy part and the
//!   policy is not: offload
//!   only batches datagrams of equal size, and a QUIC client's egress is small
//!   request packets whose lengths jitter as varint widths change. Making the
//!   runs long means padding, and a load generator that inflates its own
//!   traffic is answering a different question than the one it was asked.
//!   zoxy-io/zrk#76 carries the argument and the measurement that settles it.
//! * **No connection migration, no 0-RTT, no session resumption.** A run that
//!   reconnects pays a full handshake every time.
//! * **Fixed comptime limits.** `Connection` is a comptime-sized value —
//!   `footprint_octets` below is what one costs — so `--streams` cannot exceed
//!   `requests_max` and a request body cannot exceed the stream send buffer.
//!   `cli.zig` enforces both rather than letting them fail on the wire.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const net = std.Io.net;
const h3 = @import("h3");
const quic = h3.quic;

const cli = @import("cli.zig");
const conn = @import("connection.zig");
const httpmod = @import("http.zig");
const tlsmod = @import("tls.zig");
const zssl = @import("zssl");
const workload = @import("workload.zig");

/// Request streams this endpoint tracks at once, which is the ceiling on
/// `--streams` for an HTTP/3 run.
///
/// A limit rather than a policy: `Connection` and `Http3` are comptime-sized
/// values, so this number is spent whether or not a run uses it. See
/// `footprint_octets`.
pub const requests_max: u32 = 16;

/// RFC 9114 §6.2 and RFC 9204 §4.2: a control stream and QPACK's two, each
/// way, plus room for §6.2.3's reserved types to arrive without being an
/// error.
const unidirectional_max: u32 = 4;

/// The QUIC stream table, which is **not** `requests_max` and is not `2 ×` it
/// either.
///
/// Two things are being sized at once. RFC 9000 §3.2 makes an identifier at
/// index N mean N+1 streams of that kind exist, so whatever this endpoint
/// advertises is a claim the peer may make on the table all at once, and the
/// same again for what it opens itself; a table smaller than that answers a
/// conforming peer with `STREAM_LIMIT_ERROR`, which is this endpoint's sizing
/// mistake reported as the peer's protocol error.
///
/// The other thing is retirement lag, and it is the one that bites. A stream
/// leaves the table only when *both* halves are finished, and `Streams`
/// retires in identifier order from a contiguous watermark — so a response
/// that completed on stream 40 frees nothing while stream 4's own FIN is still
/// waiting to be acknowledged. Under load the set of "finished but not yet
/// retired" streams is several times the set of in-flight ones, and a table
/// sized for the in-flight set alone fills, refuses every new request, and
/// never drains: a 20-second soak at depth 32 collapsed from 60k req/s to zero
/// in about a second, and stayed there.
///
/// Four times the request ceiling is that headroom. It is a bound, not a
/// guarantee, which is why `issue` treats `TooManyStreams` as backpressure
/// rather than as a failed request — the table filling is this endpoint
/// running out of room, not the target doing anything wrong.
const streams_max: u32 = 4 * requests_max + 2 * unidirectional_max;

/// The two flow-control windows, per stream.
///
/// Deliberately smaller than `h3`'s own defaults (64 KiB and 16 KiB), because
/// they are multiplied by `streams_max` and then by `-c`. A response larger
/// than the receive window is not refused — the window slides as `consume`
/// releases octets — it just takes more round trips, which is the right trade
/// for a tool whose common case is a small response measured a million times.
const stream_receive_octets: u32 = 16 * 1024;

/// The send window is the hard one: a request has to *fit*, because zrk writes
/// it in a single `write` and treats a short write as a failed request rather
/// than resuming it. `cli.zig` bounds `--body` against `request_octets_max`
/// below for that reason.
const stream_send_octets: u32 = 4 * 1024;

/// A certificate chain with an intermediate is comfortably past `h3`'s 8 KiB
/// default, and RFC 9001 §4.4 makes running out of room a connection error
/// rather than a stall — so a default that is too small fails as
/// `CRYPTO_BUFFER_EXCEEDED` on the handshake of a server that did nothing wrong.
const crypto_octets: u32 = 32 * 1024;

const Connection = quic.Connection(.{
    .crypto_octets = crypto_octets,
    .streams_max = streams_max,
    .stream_receive_octets = stream_receive_octets,
    .stream_send_octets = stream_send_octets,
    .connection_receive_octets = 1 << 20,
    .sent_max = 256,
});

const Http3 = h3.Http3(.{
    .requests_max = requests_max,
    .unidirectional_max = unidirectional_max,
});

/// What one connection's transport state costs, exported so a `-c` that would
/// not fit in memory can be refused before it is launched rather than after.
pub const footprint_octets: usize = @sizeOf(State);

/// The largest request this file can put on a stream: the QPACK HEADERS frame,
/// and a DATA frame carrying `--body` after it, both of which have to fit in
/// one `Connection.write`.
pub const request_octets_max: usize = stream_send_octets;

/// Datagrams built per flush before the loop goes back to the socket. A bound
/// rather than "until `wantsSend` is false", because a connection that always
/// wants to send is a bug this loop should not turn into a hang.
const flush_datagrams_max: u32 = 32;

/// One read's buffer.
///
/// Far past a datagram, because with generic receive offload one read is a
/// *burst*: the kernel coalesces consecutive datagrams of one flow into a
/// single buffer and reports the segment size out of band. 64 KiB is the
/// kernel's own ceiling on that, so a larger buffer could not be filled and a
/// smaller one would cap the batch below what the path offers.
///
/// It is spent per connection whether or not the kernel does any coalescing —
/// 64 KiB against the megabyte-and-a-half of stream windows beside it, so a
/// `-c 100` run pays about six megabytes for the whole fleet. See
/// `footprint_octets`.
const receive_octets: usize = 64 * 1024;

/// Room for the control messages one read can carry. `UDP_GRO` is a single
/// cmsg of twenty-four octets; this is an order of magnitude of slack so that
/// a kernel with something else to say cannot truncate it.
const control_octets: usize = 256;

/// RFC 3542's `CMSG_ALIGN`: a control message header begins on a boundary of
/// its first field, which is a `usize`.
fn cmsgAlign(len: usize) usize {
    return (len + @sizeOf(usize) - 1) & ~(@as(usize, @sizeOf(usize)) - 1);
}

/// Eight octets is what most implementations use and is well inside RFC 9000
/// §17.2's twenty.
const connection_id_octets: usize = 8;

/// Events taken from `Http3.receive` per stream, per pass.
const events_per_stream_max: usize = 16;

/// Events taken from `Connection.poll` per pass. Larger than the connection's
/// own queue, so a pass always empties it.
const events_per_poll_max: u32 = 256;

/// How long the loop may sleep with nothing else to wait for. Not a protocol
/// bound: it is how often `stop` is re-read, so a `SIGINT` or a finished run
/// is noticed promptly on an idle connection.
const idle_slice_ns: u64 = 20 * std.time.ns_per_ms;

/// A field section decodes to several times the octets it arrived as, and the
/// buffer for that is the caller's — `Http3` holds no per-stream storage.
/// Only `:status` is read out of it, but the decoder still needs room for the
/// whole list.
const field_buffer_octets: usize = 8 * 1024;

/// `SETTINGS_MAX_FIELD_SECTION_SIZE`, offered to the peer and enforced here.
const field_section_octets_max: u64 = 64 * 1024;

/// How long the handshake is given before the connection is abandoned as a
/// connect error, when no `--timeout` says otherwise. A server that answers
/// nothing at all would otherwise hold the connection until the run ended.
const handshake_deadline_ns: u64 = 10 * std.time.ns_per_s;

/// How long the handshake is given when `--timeout` is set, as a multiple of
/// it.
///
/// Two, because that is what the TCP path gives the same work: one
/// `--timeout` for the connect and another for the TLS handshake after it.
/// QUIC does both in one exchange. One `--timeout` also left a lost datagram
/// no way back: RFC 9002 §6.2.2 starts the RTT estimate at 333 ms, so the
/// first probe goes out about a second in, which is when a 1 s `--timeout`
/// gave the attempt up.
///
/// Under load the bound decides how long a queue of handshakes may take to
/// drain. 1,000 connections opening at once against haproxy held to a quarter
/// of a CPU, at a 1 s `--timeout`, locally: 2,067 connect errors over the first
/// 6 s at one `--timeout`, and 533, all in the first 3 s, at two together with
/// `abandon` and `reconnectPause`.
const handshake_bound_multiple: u64 = 2;

fn handshakeBound(timeout_ns: u64) u64 {
    return if (timeout_ns != 0) handshake_bound_multiple * timeout_ns else handshake_deadline_ns;
}

/// How long `run` waits before the next attempt after one failed: 5 ms, so
/// that a target refusing everything does not spin the CPU building
/// handshakes, and a share of one `--timeout` (a second without one) taken
/// from `draw`.
///
/// The share is for failures that a shared bound makes all at once.
/// Connections that opened together and waited in the same queue reach the
/// handshake bound together, and without it they all come back in the same
/// millisecond: on c1k-h3, up to 1,000 Initials on one UDP socket at once.
/// TCP needs none of this, because the listen backlog holds a burst of SYNs,
/// while a UDP socket's receive buffer at the kernel's default of 208 KiB
/// holds fewer than two hundred Initials.
fn reconnectPause(timeout_ns: u64, draw: u64) Io.Duration {
    const spread_ns: u64 = if (timeout_ns != 0) timeout_ns else std.time.ns_per_s;
    return .fromNanoseconds(5 * std.time.ns_per_ms + draw % spread_ns);
}

/// How long an established connection may go without hearing anything from the
/// peer before it is abandoned and rebuilt, as a multiple of `--timeout`.
///
/// Two rather than one, so that a single request outliving its bound does not
/// retire a connection the peer is still answering on every other stream —
/// which is the churn `--deadline-abort` is off by default to avoid.
const progress_bound_multiple: u64 = 2;

/// RFC 9114 §3.1: the one protocol to offer, and the one zssl's QUIC mode
/// requires the server to select (RFC 9001 §8.1).
const h3_alpn: []const []const u8 = &.{"h3"};

/// How many handshake octets are handed to zssl per call. zssl takes every
/// octet it is given into its reassembly buffer, which has to hold the
/// server's largest message and nothing much past it; a datagram's worth at a
/// time keeps the push behind the message it is completing however much the
/// connection had buffered.
const crypto_feed_octets: usize = 1200;

/// zssl's encryption levels in h3's terms: 1-RTT is `application` there.
fn levelOf(level: zssl.quic.Level) quic.crypto.Level {
    return switch (level) {
        .initial => .initial,
        .handshake => .handshake,
        .application => .one_rtt,
    };
}

fn suiteOf(suite: tlsmod.CipherSuite) quic.crypto.Suite {
    return switch (suite) {
        .aes_128_gcm_sha256 => .aes_128_gcm_sha256,
        .aes_256_gcm_sha384 => .aes_256_gcm_sha384,
        .chacha20_poly1305_sha256 => .chacha20_poly1305_sha256,
    };
}

/// RFC 9000 §2.1: client-initiated unidirectional streams are 2, 6, 10. Fixed
/// rather than allocated, because there are exactly three and their order is
/// this endpoint's choice.
const control_stream: u64 = 2;
const qpack_encoder_stream: u64 = 6;
const qpack_decoder_stream: u64 = 10;

/// RFC 9114 §8.1's `H3_REQUEST_CANCELLED`, which is what a request abandoned
/// on its own `--timeout` or `--deadline` is.
const h3_request_cancelled: u64 = 0x010c;

/// RFC 9114 §8.1's `H3_NO_ERROR`: a close that is a shutdown, not a failure.
const h3_no_error: u64 = 0x0100;

/// RFC 9114 §8.1's `H3_REQUEST_REJECTED`: the peer declined a request without
/// processing any of it, which §4.1.1 makes safe to send again.
const h3_request_rejected: u64 = 0x010b;

/// One request in flight on this connection.
///
/// Deliberately the same fields as `connection.Slot`, and for the same reasons:
/// `scheduled` is the only clock a latency is measured against, and the two
/// bounds collapse into one absolute deadline so a slot needs one comparison
/// rather than two.
const Slot = struct {
    /// Claimed by the loop when the request goes out, freed when the response
    /// completes or the slot's deadline passes.
    busy: bool = false,
    /// The bidirectional stream carrying it.
    stream: u64 = 0,
    /// When this request was *supposed* to go out.
    scheduled: Io.Timestamp = .zero,
    /// `:status`, once the response's field section has arrived.
    status: ?u16 = null,
    /// Response octets seen so far, field section included.
    bytes: u64 = 0,
    /// Absolute monotonic-ns deadline for this request (0 = none), and whether
    /// it came from the coordinated-omission abort bound rather than the wire
    /// timeout.
    deadline_ns: u64 = 0,
    deadline_co: bool = false,
    /// Whether this is the request's second attempt, after the peer declined
    /// the first. A second refusal is charged rather than retried, so a peer
    /// that declines everything is a run of errors and not a silent loop.
    retried: bool = false,
    /// The schedule position the request was generated for, so a retry asks a
    /// workload for the same request again. See `workload.Workload.VTable`.
    seq: u64 = 0,
};

/// A declined request waiting to go out again. See `State.retry`.
const Retry = struct {
    scheduled: Io.Timestamp,
    seq: u64,
};

/// Everything one connection needs that is too large for a coroutine stack.
///
/// Allocated once per connection by `stats.Fleet`, exactly like `tls.State`,
/// and reused across every reconnect that connection makes. `Connection` is a
/// fixed-size value whose buffers are sized at comptime, so this block is the
/// whole of the transport's memory: there is no allocator below it.
pub const State = struct {
    connection: Connection = undefined,
    http3: Http3 = undefined,
    /// The TLS client: zssl's, the one the TCP transports run, in RFC 9001
    /// mode. Holds libcrypto state from `begin` until `deinit` or the next
    /// `begin`, which is what `client_live` tracks.
    client: zssl.ClientHandshake = undefined,
    client_live: bool = false,
    /// zssl's reassembly space: the server's largest handshake message, plus
    /// one feed's worth. zssl's push fails when what it already holds of a
    /// message and the new chunk overflow the buffer together, so without
    /// the margin a Certificate message within a chunk of the limit could be
    /// refused as too large depending on how its bytes happened to arrive.
    reassembly: [tlsmod.reassembly_bytes + crypto_feed_octets]u8 = undefined,
    /// Where zssl writes our Finished flight.
    crypto_out: [zssl.ClientHandshake.quic_out_bytes_min]u8 = undefined,
    /// Our transport parameters. Here rather than on `begin`'s frame because
    /// a HelloRetryRequest's second ClientHello carries them again, and that
    /// is written from `pumpCrypto`.
    parameters: [zssl.quic.transport_parameters_bytes_max]u8 = undefined,
    parameters_len: usize = 0,

    slots: [requests_max]Slot = @splat(.{}),
    /// Streams the connection has reported data on, so a pass can drain each
    /// of them once. A response arrives on a stream this endpoint opened, but
    /// the peer's control stream is one only an event can announce.
    readable: [streams_max]u64 = @splat(0),
    readable_len: usize = 0,
    /// The next client-initiated bidirectional identifier: 0, 4, 8, ...
    next_stream: u64 = 0,
    /// Whether this endpoint's control and QPACK streams have gone out.
    http3_started: bool = false,
    /// The identifier the peer's GOAWAY named, once one has arrived. RFC 9114
    /// §5.2: no request is opened after it, and requests already on a stream
    /// at or past it were never processed.
    goaway: ?u64 = null,

    /// Requests the peer declined without processing, oldest first, by the
    /// time each was *scheduled*. They go out again ahead of the schedule, so
    /// a server retiring a connection costs a retry rather than a failure,
    /// and a retried latency still runs from when the request should have
    /// been sent.
    ///
    /// Kept across reconnects — the next connection is where they are sent.
    /// Never more than the slot table: an entry only ever comes out of a busy
    /// slot, and `issue` fills a slot from here before it takes a new one.
    retry: [requests_max]Retry = undefined,
    retry_len: usize = 0,

    /// Responses, kept for a workload's `response` hook, one capture per
    /// slot. Null — and nothing kept — for every other run.
    collector: ?*conn.Collector = null,

    datagram: [Connection.datagram_octets]u8 = undefined,
    incoming: [receive_octets]u8 = undefined,
    /// zrk's trust decision, held here rather than on `begin`'s frame because
    /// the verifier is reached later — from inside `pumpCrypto`, when the
    /// peer's chain arrives — and the callback holds a pointer to it.
    trust: tlsmod.Trust = undefined,

    /// Where the kernel writes the control messages that came with a read.
    ///
    /// Aligned rather than merely sized: the first thing done with it is to
    /// read a `cmsghdr` out of the front, and a `[N]u8` is aligned to one, so
    /// that read panics without the alignment.
    control: [control_octets]u8 align(@alignOf(usize)) = undefined,
    fields: [field_buffer_octets]u8 = undefined,

    /// The block arrives from `allocator.alloc` undefined, and nothing may read
    /// a field before this runs.
    pub fn init(self: *State) void {
        self.* = .{};
    }

    /// Release the TLS client's libcrypto state, if a handshake left any.
    pub fn deinit(self: *State) void {
        if (!self.client_live) return;
        self.client.deinit();
        self.client_live = false;
    }
};

/// The request as the octets that go on a stream: a QPACK HEADERS frame, and a
/// DATA frame carrying the body when there is one.
///
/// Built once for the whole run and replayed byte-identically on every stream
/// of every connection, which is the same trade `buildRequestBlock` makes for
/// HTTP/2 and is legal for the same reason: this endpoint advertises
/// `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, so the encoding touches no dynamic
/// table and depends on no encoder state.
///
/// The result is the caller's to free.
pub fn buildRequest(allocator: std.mem.Allocator, cfg: *const cli.Config) ![]u8 {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const tmp = scratch.allocator();

    const fixed: workload.Fixed = .init(cfg);
    const fields = try httpmod.buildRequestFields(tmp, cfg, &fixed.request);
    const buffer = try tmp.alloc(u8, request_octets_max);
    return allocator.dupe(u8, try encodeRequest(tmp, buffer, fields, cfg.body));
}

/// Encode one request's HEADERS frame, and a DATA frame for `body` when there
/// is one, into `buffer`; returns the octets written, which borrow it.
/// `scratch` holds the QPACK-typed copy of the field list.
///
/// The fixed request is this, once. A workload's are this per send, into a
/// buffer each connection keeps (see `workload.Generator`). `buffer` past
/// `request_octets_max` buys nothing: a stream's send buffer is that size, and
/// `issue` refuses a request it cannot write whole.
pub fn encodeRequest(
    scratch: std.mem.Allocator,
    buffer: []u8,
    fields: []const httpmod.Field,
    body: []const u8,
) ![]const u8 {
    // Into h3's field type at the last moment; see `http.Field`.
    const qpack_fields = try scratch.alloc(h3.qpack.Field, fields.len);
    for (qpack_fields, fields) |*out, in| out.* = .{ .name = in.name, .value = in.value };

    // `writeHeaders` reads nothing off the instance — it is a method only
    // because the rest of the frame writers are — so a throwaway one encodes
    // the block that every real connection will replay.
    var encoder: Http3 = .init(.client);
    var written = encoder.writeHeaders(buffer, qpack_fields) catch return error.RequestTooLarge;

    if (body.len > 0) {
        const header = Http3.writeData(buffer[written..], body.len) catch
            return error.RequestTooLarge;
        written += header;
        if (written + body.len > buffer.len) return error.RequestTooLarge;
        @memcpy(buffer[written..][0..body.len], body);
        written += body.len;
    }

    return buffer[0..written];
}

/// Run one HTTP/3 connection until `end` (or `stop`). Never returns an error:
/// every failure is folded into `counters` and recovered from by reconnecting,
/// exactly as `connection.run` does for TCP.
pub fn run(p: *conn.Params) void {
    const io = p.io;
    const state = p.h3_state orelse {
        // Unreachable through `runner.zig`, which allocates the block whenever
        // `--http3` is set. Counted rather than asserted so a wiring mistake
        // shows up as a run that failed instead of a process that died.
        conn.noteError(p, .connect);
        return;
    };

    // The schedule is the connection's, not the attempt's: `send_index` is the
    // coordinated-omission-correct request counter, and it persists across
    // reconnects so a stall is caught up rather than reset.
    var anchor: ?Io.Timestamp = null;
    var send_index: u64 = 0;

    // A dynamic workload's requests, generated per send. Like `send_index`,
    // it outlives every attempt, so a request generated before a reconnect is
    // the one sent after it.
    var generator_storage: workload.Generator = undefined;
    const generator: ?*workload.Generator = if (p.dynamic) |dynamic| blk: {
        generator_storage = workload.Generator.open(dynamic, .http3, p.index) catch |err| {
            conn.failWorkload(p, err);
            return;
        };
        break :blk &generator_storage;
    } else null;
    defer if (generator) |g| g.close();

    var collector_storage: conn.Collector = undefined;
    if (generator) |g| if (g.wantsResponses()) {
        collector_storage = conn.Collector.init(g, requests_max) catch |err| {
            conn.failWorkload(p, err);
            return;
        };
        state.collector = &collector_storage;
    };
    defer if (state.collector) |c| {
        c.deinit();
        state.collector = null;
    };

    while (!p.stop.load(.monotonic) and conn.now(io).nanoseconds < p.end.nanoseconds) {
        serve(p, state, generator, &anchor, &send_index);
        if (p.stop.load(.monotonic)) return;
        if (conn.now(io).nanoseconds >= p.end.nanoseconds) return;
        // A connection the peer retired with GOAWAY is replaced at once. The
        // backoff is for a target refusing everything, and a server recycling
        // connections is not one: the pause would land in every retried
        // request's latency.
        if (state.goaway != null) continue;
        var draw: [8]u8 = undefined;
        io.random(&draw);
        io.sleep(reconnectPause(p.timeout_ns, std.mem.readInt(u64, &draw, .little)), .awake) catch return;
    }
}

/// One connection attempt: bind, handshake, serve requests, close.
fn serve(
    p: *conn.Params,
    state: *State,
    generator: ?*workload.Generator,
    anchor: *?Io.Timestamp,
    send_index: *u64,
) void {
    const io = p.io;
    // Before anything that can fail: `run` reads this to decide whether the
    // attempt ended in a GOAWAY, and a stale one would skip its backoff.
    state.goaway = null;

    // A fresh ephemeral port per attempt. QUIC identifies a connection by its
    // connection ID rather than its 4-tuple, so this is not required — but
    // rebinding is what makes a reconnect unambiguous to a server that is still
    // holding the old connection's state.
    const any: net.IpAddress = switch (p.address) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    var socket = any.bind(io, .{ .mode = .dgram }) catch |err| {
        conn.noteConnectFailure(p, err);
        return;
    };
    defer socket.close(io);
    enableOffload(&socket);

    // The clock. `h3` takes `now_ns` as a parameter and reads none, so this is
    // the owner of one; the origin is this attempt's start, which keeps every
    // value the transport sees inside a `u64` of nanoseconds.
    const origin = conn.now(io);

    if (!begin(p, state)) return;

    // A handshake that never completes is a connect error, and it has to be
    // bounded by something: a peer that answers no datagram at all would
    // otherwise hold this coroutine until the run ended, contributing one
    // failure where it should contribute a stream of them.
    const handshake_bound_ns = handshakeBound(p.timeout_ns);

    // And the same question for a connection that *did* handshake and then
    // stopped hearing anything.
    //
    // TCP answers this for the serial path: a wire timeout shuts the socket
    // down, and the request and the connection die together. QUIC has no such
    // coupling — a request is a stream, `expire` resets that one stream, and a
    // connection whose peer has gone away silently is a connection this loop
    // will happily keep paying `--timeout` on, one request at a time, until the
    // run ends. Stopping the target mid-run and starting it again is what
    // showed it: the server came back after three seconds and the run did not,
    // spending its remaining eight seconds timing out against a connection that
    // could never answer.
    //
    // Progress is anything from the peer, not a completed response: a server
    // that is merely slow is still there, and retiring a live connection would
    // throw away the streams already on it.
    const progress_bound_ns: u64 = if (p.timeout_ns != 0)
        progress_bound_multiple * p.timeout_ns
    else
        handshake_deadline_ns;
    var progress_ns: u64 = 0;

    while (true) {
        if (p.stop.load(.monotonic)) return;
        const t = conn.now(io);
        if (t.nanoseconds >= p.end.nanoseconds) return;
        const now_ns: u64 = @intCast(t.nanoseconds - origin.nanoseconds);

        if (!pumpCrypto(p, state)) return;

        if (state.connection.state == .handshaking and now_ns > handshake_bound_ns) {
            conn.noteConnectFailure(p, error.HandshakeTimeout);
            abandon(p, state, &socket, now_ns);
            return;
        }
        // Requests whose own bound already fired were counted and freed by
        // `expire`, so they are not busy any more and `abandonAll` cannot
        // charge them twice. What it does charge is the requests that were
        // still inside their timeout when the connection was given up, and
        // those are real failures: they were on the wire and no answer is
        // coming.
        if (state.connection.state == .established and now_ns - progress_ns > progress_bound_ns) {
            _ = abandonAll(p, state, .read);
            abandon(p, state, &socket, now_ns);
            return;
        }

        // Poll before draining, not after. `poll` is what says a stream has
        // data; draining first would read the streams the *previous* datagram
        // announced and leave this one's until something else woke the loop —
        // an acknowledgement timer, usually, which turns a response that has
        // fully arrived into one that lands a max-ack-delay late. Every
        // latency this tool reports would carry that.
        if (!pollTransport(p, state)) return;
        if (!drain(p, state)) return;

        if (state.connection.state == .established) {
            if (!state.http3_started and !startHttp3(p, state)) return;
            issue(p, state, generator, anchor, send_index);
        }

        expire(p, state);

        // RFC 9114 §5.2's graceful shutdown, from the client's side: once
        // every request the peer accepted before its GOAWAY has been answered,
        // there is nothing left on this connection, so close it cleanly and
        // let `run` open the next one.
        if (state.goaway != null and busySlots(state) == 0) {
            state.connection.closeApplication(h3_no_error);
            _ = flush(p, state, &socket, now_ns);
            return;
        }

        if (!flush(p, state, &socket, now_ns)) return;

        // A CONNECTION_CLOSE from the peer ends the attempt. Requests still in
        // flight are the peer's answer to them, so they count as read errors —
        // the same judgement the TCP path makes when a server hangs up mid
        // response.
        switch (state.connection.state) {
            .draining, .closing => {
                _ = abandonAll(p, state, .read);
                return;
            },
            else => {},
        }

        const wait_ns = waitFor(p, state, anchor, send_index.*, origin);
        const timeout: Io.Timeout = .{ .duration = .{
            .raw = Io.Duration.fromNanoseconds(wait_ns),
            .clock = .awake,
        } };
        // `receiveManyTimeout` rather than `receiveTimeout`, for the control
        // buffer and nothing else: `receiveTimeout` builds its own
        // `IncomingMessage` with an empty `control`, so the segment size the
        // kernel reports would have nowhere to land. One message either way.
        var incoming = [_]net.IncomingMessage{.init};
        incoming[0].control = &state.control;
        const maybe_error, const count = socket.receiveManyTimeout(
            io,
            &incoming,
            &state.incoming,
            .{},
            timeout,
        );
        if (maybe_error) |err| switch (err) {
            error.Timeout => {
                // A wait that timed out is not the transport's timer firing.
                // `waitFor` also wakes for the next scheduled send, a
                // request's bound, the run's end, and every `idle_slice_ns`;
                // `onTimeout` is RFC 9002 §A.9's OnLossDetectionTimeout and
                // takes every call as the loss timer having expired.
                //
                // 3.0.3 called it on every wake. On a connection the peer had
                // not answered within 20 ms, that was a probe timeout every
                // 20 ms, two probes each, each one resending whatever was
                // unacknowledged: about 90 Initials a second from a handshake
                // where RFC 9002 sends one probe after a second and then
                // waits twice as long each time. On c1k-h3, 1,000 connections
                // did that to a 1-CPU proxy still working through their first
                // handshakes, and haproxy completed no request.
                const woke_ns = elapsed(io, origin);
                if (state.connection.timeout()) |at| {
                    if (woke_ns >= at) state.connection.onTimeout(woke_ns);
                }
                continue;
            },
            else => {
                failAll(p, state, .read);
                return;
            },
        };
        if (count == 0) continue;
        progress_ns = elapsed(io, origin);

        // What arrived is one datagram, or — where the kernel coalesced a
        // burst — several laid end to end. `Burst` is the only thing that can
        // tell the two apart, because from the buffer alone a coalesced read
        // looks exactly like one large datagram.
        var burst = burstOf(incoming[0]);
        // Bounded: every pass consumes at least one octet of a buffer that
        // cannot exceed `receive_octets`.
        while (burst.next()) |datagram| {
            state.connection.receive(datagram, elapsed(io, origin)) catch {
                // A datagram that does not parse or does not authenticate is
                // discarded inside the connection; what reaches here is a
                // protocol error, and RFC 9000 §10.2 says close rather than
                // ignore.
                failAll(p, state, .read);
                return;
            };
        }
    }
}

/// Ask the kernel to hand this socket a burst per read rather than a datagram.
///
/// Generic receive offload coalesces consecutive datagrams of one flow into a
/// single buffer and reports the segment size as a control message, which turns
/// the response to a request — three or four full-size datagrams for a body of
/// any size — into one syscall instead of four. zrk reads far more than it
/// writes, so this is the side that pays.
///
/// Worth about 40%: against a server that segments its sends, a read carries
/// 3.3 datagrams rather than one, and a 4 KiB-body workload goes from 14.9k to
/// 20.5k requests a second. That figure took two attempts to get, and the
/// first one said zero — the target was reached through a published container
/// port, and `docker-proxy` relays every datagram through userspace one at a
/// time, so the bursts were taken apart before they arrived. A benchmark rig
/// with a userspace relay in the path cannot see this feature at all.
///
/// Best effort, and deliberately silent. It is Linux-only (macOS has no
/// equivalent), it wants a kernel from 5.0, and a container or a sandbox may
/// refuse it. Every one of those is a *performance* answer, not a correctness
/// one: without it `segmentOctets` finds no control message, the read is one
/// datagram, and the loop behaves as if offload had never been asked for. There
/// is nothing for a caller to do about a refusal, so there is nothing to
/// report.
fn enableOffload(socket: *net.Socket) void {
    if (builtin.os.tag != .linux) return;
    const linux = std.os.linux;
    const on: c_int = 1;
    std.posix.setsockopt(
        socket.handle,
        linux.IPPROTO.UDP,
        linux.UDP.GRO,
        std.mem.asBytes(&on),
    ) catch {};
}

/// The datagrams one read carries, in order.
///
/// A coalesced read is several laid end to end, every one the reported segment
/// size except the last; an ordinary read is one datagram, which is the same
/// shape with a segment size of the whole buffer. One shape rather than two is
/// the point — the receive loop has no branch for "did the kernel coalesce".
const Burst = struct {
    rest: []u8,
    segment: usize,

    fn next(self: *Burst) ?[]u8 {
        if (self.rest.len == 0) return null;
        std.debug.assert(self.segment > 0);
        const take = @min(self.segment, self.rest.len);
        const datagram = self.rest[0..take];
        self.rest = self.rest[take..];
        return datagram;
    }
};

fn burstOf(message: net.IncomingMessage) Burst {
    const coalesced = segmentOctets(message.control);
    var data = message.data;
    const segment = coalesced orelse data.len;

    if (message.flags.trunc) {
        // The buffer was too small for what arrived and the kernel dropped the
        // tail, so the last piece is half a datagram. `receive_octets` is sized
        // at the kernel's *default* ceiling on a coalesced read and a device's
        // `gro_max_size` can be tuned above it, so this is reachable rather
        // than theoretical. QUIC would discard the fragment anyway — silently,
        // as a packet that does not authenticate — so it goes here instead,
        // where the reason for dropping it is known.
        data = if (coalesced) |size| data[0 .. data.len - data.len % size] else data[0..0];
    }

    return .{ .rest = data, .segment = @max(segment, 1) };
}

/// The segment size a coalesced read was built from, or null when the kernel
/// coalesced nothing and the buffer is one datagram.
///
/// Every segment is exactly this long except the last, which carries whatever
/// remains — the same rule in both directions, and what makes splitting the
/// buffer a division rather than a parse.
fn segmentOctets(control: []const u8) ?usize {
    if (builtin.os.tag != .linux) return null;
    const linux = std.os.linux;
    const header_octets = cmsgAlign(@sizeOf(linux.cmsghdr));

    var offset: usize = 0;
    // Bounded by the control buffer: every pass either returns or advances
    // `offset` by at least a header, and the step is checked against what is
    // left before it is taken.
    while (control.len - offset >= @sizeOf(linux.cmsghdr)) {
        std.debug.assert(offset <= control.len);
        const header: *align(@alignOf(usize)) const linux.cmsghdr =
            @ptrCast(@alignCast(&control[offset]));

        // Written as a subtraction from what remains rather than an addition
        // to `offset`, because `len` is the kernel's number and the sum of two
        // `usize`s wraps in the build that ships — which would turn this guard
        // into the thing it is guarding against.
        if (header.len < @sizeOf(linux.cmsghdr)) return null;
        if (header.len > control.len - offset) return null;

        if (header.level == linux.IPPROTO.UDP and header.type == linux.UDP.GRO) {
            // `udp_cmsg_recv` puts an `int` here, so the payload is four
            // octets. Reading two of them yields the right answer on a
            // little-endian machine and zero on a big-endian one, where the
            // whole burst would then be handed on as a single datagram, fail
            // to authenticate, and be discarded without a word.
            const payload = @sizeOf(u32);
            // Against *this* message's length, not the buffer's. A header
            // claiming less than it should, followed by a second message,
            // would otherwise read that one's `len` field as a segment size.
            if (header.len - header_octets < payload) return null;
            var octets: u32 = 0;
            @memcpy(std.mem.asBytes(&octets), control[offset + header_octets ..][0..payload]);
            // Zero would make the split consume nothing and spin. The kernel
            // does not send it; this is what says so rather than trusting it.
            if (octets == 0) return null;
            return octets;
        }

        const step = cmsgAlign(header.len);
        // Rounding up can pass the end even when `len` did not.
        if (step > control.len - offset) return null;
        offset += step;
    }
    return null;
}

/// Draw this attempt's identifiers and entropy, build the connection and the
/// TLS client, and put the ClientHello on the Initial crypto stream. False on
/// anything that makes the attempt impossible; the failure is already counted.
fn begin(p: *conn.Params, state: *State) bool {
    const io = p.io;

    var seed: [tlsmod.entropy_bytes]u8 = undefined;
    io.randomSecure(&seed) catch {
        conn.noteError(p, .connect);
        return false;
    };
    // zssl copies the scalars into its own `Config` and wipes those at
    // `deinit`; this copy is the one it cannot reach.
    defer std.crypto.secureZero(u8, &seed);
    var identifiers: [2 * connection_id_octets]u8 = undefined;
    io.randomSecure(&identifiers) catch {
        conn.noteError(p, .connect);
        return false;
    };

    const destination = quic.ConnectionId.init(identifiers[0..connection_id_octets]) catch unreachable;
    const source = quic.ConnectionId.init(identifiers[connection_id_octets..]) catch unreachable;

    state.connection = .init(.{
        .side = .client,
        .original_destination = destination,
        .source = source,
    });
    // The same numbers the transport parameters below carry. Without this the
    // stream layer enforces the *table's* size instead, which is larger than
    // what was offered — so a peer opening past the advertised limit would be
    // admitted, and RFC 9000 §3.2's implicit creation would then spend table
    // slots this endpoint had promised to nobody.
    state.connection.streams.setAdvertisedStreamLimits(requests_max, unidirectional_max);
    state.http3 = .init(.client);
    state.http3_started = false;
    state.slots = @splat(.{});
    state.readable_len = 0;
    state.next_stream = 0;

    // What this endpoint advertises: its comptime limits, not a policy. A
    // `Connection` enforces what it was built with, so advertising anything
    // else would be advertising a window it will not honour.
    state.parameters_len = quic.transport_parameters.encode(&state.parameters, &.{
        .initial_max_data = 1 << 20,
        .initial_max_stream_data_bidi_local = stream_receive_octets,
        .initial_max_stream_data_bidi_remote = stream_receive_octets,
        .initial_max_stream_data_uni = stream_receive_octets,
        .initial_max_streams_bidi = requests_max,
        // Zero here refuses the peer's control stream, which is how an HTTP/3
        // run fails before it starts: a server that cannot open one cannot send
        // SETTINGS, and a client that never sees SETTINGS is talking to nobody.
        .initial_max_streams_uni = unidirectional_max,
        .max_udp_payload_size = Connection.datagram_octets,
        .active_connection_id_limit = 2,
        .initial_source_connection_id = source,
    }) catch {
        conn.noteError(p, .connect);
        return false;
    };

    // The same trust decision the other two transports make, reached through
    // the same code: `--insecure` or a missing store is a null bundle, which
    // `Trust` answers yes to, and anything else builds the chain to a system
    // anchor and matches the name. Reset per attempt because `failed` is a
    // record of the last one.
    state.trust = .{
        .io = io,
        .bundle = if (p.insecure) null else if (p.ca_store) |store| &store.bundle else null,
        .host = p.host,
    };

    // The same client configuration the TCP transports build, plus RFC 9001
    // mode — so `--tls-*`, the trust decision and the retry share mean here
    // exactly what they mean there.
    state.deinit();
    var config = tlsmod.clientConfig(&seed, p.host, h3_alpn, &state.trust, &p.tls, &state.reassembly);
    config.quic = .{ .transport_parameters = state.parameters[0..state.parameters_len] };
    state.client = .init(&config);
    state.client_live = true;

    const hello = state.client.startCrypto();
    state.connection.cryptoIn(levelOf(hello.level), hello.bytes) catch {
        conn.noteError(p, .connect);
        return false;
    };
    return true;
}

/// Move handshake octets between the connection and the TLS client in both
/// directions, and install whatever the key schedule produced.
fn pumpCrypto(p: *conn.Params, state: *State) bool {
    // In level order, so a pass that brings the server's whole flight hands
    // zssl the ServerHello before the Handshake-level messages it keys. Each
    // level is readable only once the connection holds its receive keys,
    // which zssl installed when it got that far — so nothing here arrives at
    // a level zssl is not ready for.
    for ([_]zssl.quic.Level{ .initial, .handshake, .application }) |level| {
        while (true) {
            const available = state.connection.cryptoOut(levelOf(level));
            if (available.len == 0) break;
            const take = @min(available.len, crypto_feed_octets);
            var event = state.client.handleCrypto(level, available[0..take], &state.crypto_out) catch |err| {
                failHandshakeOrRead(p, state, err);
                return false;
            };
            // zssl copied the octets into its reassembly buffer.
            state.connection.cryptoConsumed(levelOf(level), take);
            // Every event before the next `handleCrypto`, which refuses to
            // run past one left behind.
            while (event) |ready| : (event = state.client.drainCrypto(&state.crypto_out) catch |err| {
                failHandshakeOrRead(p, state, err);
                return false;
            }) {
                if (!applyCrypto(p, state, ready)) return false;
            }
        }
    }
    return true;
}

/// Hand one of zssl's QUIC events to the connection.
fn applyCrypto(p: *conn.Params, state: *State, event: zssl.ClientHandshake.QuicEvent) bool {
    switch (event) {
        // The second ClientHello after a retry, or our Finished flight.
        .crypto => |out| state.connection.cryptoIn(levelOf(out.level), out.bytes) catch |err| {
            failHandshakeOrRead(p, state, err);
            return false;
        },
        .secret => |one| {
            // Copied: zssl's bytes are borrowed until its next call.
            var secret = quic.crypto.Secret.init(one.bytes) catch |err| {
                failHandshakeOrRead(p, state, err);
                return false;
            };
            defer secret.discard();
            // Switched rather than forwarded: `installSecret`'s direction is an
            // anonymous enum declared in its own signature, so the two types
            // are distinct even though the tags are the same.
            const installed = switch (one.direction) {
                .send => state.connection.installSecret(levelOf(one.level), .send, &secret, suiteOf(one.suite)),
                .receive => state.connection.installSecret(levelOf(one.level), .receive, &secret, suiteOf(one.suite)),
            };
            installed catch |err| {
                failHandshakeOrRead(p, state, err);
                return false;
            };
        },
        .transport_parameters => |octets| state.connection.transportParametersIn(octets) catch |err| {
            failHandshakeOrRead(p, state, err);
            return false;
        },
        // No resumption here: a ticket is read and dropped, which is what
        // keeps a server that sends two from stalling the stream behind them.
        .ticket => {},
        // Our Finished is out and the server's verified.
        .connected => conn.noteTlsSession(p, tlsmod.sessionOf(&state.client)),
    }
    return true;
}

fn handshakeCompleted(state: *const State) bool {
    return state.client_live and state.client.state == .connected;
}

/// The peer closed the connection before the handshake completed. RFC 9001
/// §4.8 carries a TLS alert as CRYPTO_ERROR, 0x0100 plus the alert, so a
/// server that shares no suite or group with the offer is told apart from
/// one that closed for a transport reason.
fn noteRefused(p: *conn.Params, state: *const State) void {
    const code = state.connection.close_code;
    const base = zssl.quic.crypto_error_base;
    if (!state.connection.close_is_application and code >= base and code - base <= std.math.maxInt(u8)) {
        conn.noteConnectFailureAlert(p, error.TlsHandshakeRefused, @intCast(code - base));
    } else {
        conn.noteConnectFailure(p, error.QuicHandshakeClosed);
    }
}

/// A TLS or key-schedule failure, charged to whichever phase it happened in:
/// before the connection is established, a connect failure named the way the
/// TCP transports name theirs; after it, a post-handshake message we could
/// not read, which kills the connection and every request on it.
fn failHandshakeOrRead(p: *conn.Params, state: *State, err: anyerror) void {
    if (state.connection.state == .handshaking) {
        conn.noteConnectFailure(p, state.trust.classify(err));
    } else {
        failAll(p, state, .read);
    }
}

/// RFC 9114 §6.2: this endpoint's three unidirectional streams, sent as soon as
/// there are 1-RTT keys to send them under.
///
/// The QPACK streams carry their type octet and nothing else, ever. This
/// endpoint advertises `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, so it will never
/// encode a dynamic table instruction — but RFC 9204 §4.2 still expects the
/// streams to exist, and a server that waits for them before answering is a
/// server this client would otherwise hang on.
fn startHttp3(p: *conn.Params, state: *State) bool {
    var buffer: [256]u8 = undefined;
    const control = state.http3.writeControl(&buffer) catch {
        conn.noteError(p, .connect);
        return false;
    };
    const written = state.connection.write(control_stream, buffer[0..control], false) catch {
        conn.noteError(p, .connect);
        return false;
    };
    if (written != control) {
        conn.noteError(p, .connect);
        return false;
    }
    inline for (.{
        .{ qpack_encoder_stream, h3.stream.Type.qpack_encoder },
        .{ qpack_decoder_stream, h3.stream.Type.qpack_decoder },
    }) |pair| {
        const octets = h3.stream.write(&buffer, pair[1]) catch {
            conn.noteError(p, .connect);
            return false;
        };
        _ = state.connection.write(pair[0], buffer[0..octets], false) catch {
            conn.noteError(p, .connect);
            return false;
        };
    }
    state.http3_started = true;
    return true;
}

/// Open as many requests as the schedule, the slot table and the peer's stream
/// limit allow — and no more.
///
/// Structurally `connection.zig`'s serial request loop with the blocking
/// exchange taken out of the middle. Every step it shares with that loop means
/// what it means there; a send that is not due yet simply returns, and the
/// wait `waitFor` computes is what brings the loop back at the right moment.
fn issue(
    p: *conn.Params,
    state: *State,
    generator: ?*workload.Generator,
    anchor: *?Io.Timestamp,
    send_index: *u64,
) void {
    const io = p.io;
    const depth = @min(p.streams, requests_max);

    // Bounded by the slot table: every pass either sends (consuming a slot),
    // sheds (consuming an index and continuing), or returns.
    for (0..requests_max) |_| {
        if (busySlots(state) >= depth) return;
        const slot = freeSlot(state) orelse return;
        // The peer decides how many identifiers this endpoint may use; writing
        // to one it has not permitted is a connection error at the far end
        // rather than a short write here.
        if (!state.connection.streams.peerPermits(state.next_stream)) return;
        // RFC 9114 §5.2: no new request after a GOAWAY, whatever identifier it
        // named. What is still waiting goes out on the next connection.
        if (state.goaway != null) return;

        // A request the peer declined goes first, at the time it was scheduled
        // for — it is older than anything the schedule has due, and it is not
        // a new request, so it does not advance `send_index`.
        const retrying = state.retry_len > 0;
        const seq = if (retrying) state.retry[0].seq else send_index.*;

        // Generated before the clock is read, so that its cost is never part
        // of a latency: a send that is not due yet returns below, and comes
        // back to find this request already held; a closed-loop send reads its
        // `scheduled` time after it.
        const request = if (generator) |g| (g.at(seq) catch |err| {
            conn.failWorkload(p, err);
            return;
        }).http3 else p.h3_request;

        const t = conn.now(io);
        if (t.nanoseconds >= p.end.nanoseconds) return;

        // Closed loop has no schedule to solve: the send is intended for
        // whenever a stream frees, which degenerately zeroes the pacing wait,
        // the deadline check and the coordinated-omission correction, leaving
        // genuine round-trip latency.
        if (anchor.* == null) anchor.* = t;
        const scheduled = if (retrying) state.retry[0].scheduled else if (p.schedule == .closed) t else blk: {
            const offset = p.schedule.offsetNs(send_index.*, p.phase);
            break :blk anchor.*.?.addDuration(Io.Duration.fromNanoseconds(@intCast(offset)));
        };

        // Not due yet. Nothing to shed and nothing to send; the loop sleeps.
        if (scheduled.nanoseconds > t.nanoseconds) return;

        const behind_ns: i128 = t.nanoseconds - scheduled.nanoseconds;
        if (behind_ns > 0) conn.noteBehind(p, @intCast(behind_ns));

        // Deadline shedding: a request already staler than the deadline can
        // never meet it, so fail it now — without touching the wire — and move
        // on. This is what lets the connection drain a backlog and keep
        // measuring near-live latency instead of serializing through an
        // ever-staler queue.
        if (p.deadline_ns != 0 and behind_ns > p.deadline_ns) {
            conn.noteDeadline(p);
            advance(state, send_index, retrying);
            continue;
        }

        const id = state.next_stream;
        const written = state.connection.write(id, request, true) catch |err| switch (err) {
            // Backpressure, not a failure. The stream table is full of streams
            // that have finished and are waiting their turn to retire (see
            // `streams_max`), or the peer's connection-level window is spent.
            // Neither is the target answering wrongly, and neither is
            // permanent: `send_index` is deliberately *not* advanced, so this
            // request goes out on a later pass and its coordinated-omission
            // latency carries the wait — which is exactly what a client-side
            // queue should do to the numbers.
            error.TooManyStreams, error.FlowControl => return,
            else => {
                conn.noteError(p, .write);
                return;
            },
        };
        if (written != request.len) {
            // The stream send buffer could not take the whole request. A fresh
            // stream's buffer is empty and `cli.zig` bounds `--body` against
            // it, so this is unreachable for a well-formed run — and a
            // half-written request is not one this file can resume, so the
            // stream is abandoned rather than left for the peer to parse.
            state.connection.resetStream(id, h3_request_cancelled) catch {};
            state.next_stream += 4;
            conn.noteError(p, .write);
            return;
        }

        // RFC 9000 §2.1: client-initiated bidirectional streams are 0, 4, 8 —
        // the two least significant bits are the type, and this assertion is
        // what keeps that a fact rather than a comment.
        std.debug.assert(state.next_stream % 4 == 0);
        state.next_stream += 4;
        advance(state, send_index, retrying);

        // Both bounds are absolute timestamps — the wire timeout from the
        // actual send, the coordinated-omission abort from `scheduled` — so the
        // earlier one binds and the two collapse into a single deadline.
        const wire_deadline_ns: u64 = if (p.timeout_ns != 0)
            @intCast(t.nanoseconds + @as(i128, p.timeout_ns))
        else
            0;
        const co_deadline_ns: u64 = if (p.deadline_abort and p.deadline_ns != 0)
            @intCast(scheduled.nanoseconds + @as(i128, p.deadline_ns))
        else
            0;
        const co_binds = co_deadline_ns != 0 and
            (wire_deadline_ns == 0 or co_deadline_ns <= wire_deadline_ns);

        slot.* = .{
            .busy = true,
            .stream = id,
            .scheduled = scheduled,
            .deadline_ns = if (co_binds) co_deadline_ns else wire_deadline_ns,
            .deadline_co = co_binds,
            .retried = retrying,
            .seq = seq,
        };
        if (state.collector) |c| c.captures[slotIndex(state, slot)].reset();
    }
}

/// Move past the request `issue` just sent or shed: the head of the retry
/// queue when that is where it came from, the schedule otherwise.
fn advance(state: *State, send_index: *u64, retrying: bool) void {
    if (!retrying) {
        send_index.* += 1;
        return;
    }
    std.mem.copyForwards(
        Retry,
        state.retry[0 .. state.retry_len - 1],
        state.retry[1..state.retry_len],
    );
    state.retry_len -= 1;
}

/// A request the peer did not process: freed without an error, and queued to
/// go out again at the time it was scheduled for — once. Declined a second
/// time, it is a read error like any other refusal.
fn requeue(p: *conn.Params, state: *State, slot: *Slot) void {
    if (slot.retried) {
        release(state, slot);
        conn.noteError(p, .read);
        return;
    }
    std.debug.assert(state.retry_len < state.retry.len);
    // In scheduled order, which is not the slot table's: a GOAWAY hands its
    // requests over in whatever order the table holds them.
    var at = state.retry_len;
    while (at > 0 and state.retry[at - 1].scheduled.nanoseconds > slot.scheduled.nanoseconds) : (at -= 1) {
        state.retry[at] = state.retry[at - 1];
    }
    state.retry[at] = .{ .scheduled = slot.scheduled, .seq = slot.seq };
    state.retry_len += 1;
    release(state, slot);
}

/// RFC 9114 §5.2's GOAWAY, received. False when the frame itself is a
/// connection error; the failure is already counted.
fn goAway(p: *conn.Params, state: *State, identifier: u64) bool {
    // §7.2.6: from a server, the identifier is a client-initiated
    // bidirectional stream. `Http3` cannot check this — it does not know which
    // end it is reading for.
    if (identifier % 4 != 0) {
        failAll(p, state, .read);
        return false;
    }
    state.goaway = identifier;
    // §5.2: a request on a stream at or past the identifier "was not or will
    // not be processed", so it is retried rather than charged. The ones below
    // it are the peer's to finish, and the connection closes when they have.
    for (&state.slots) |*slot| {
        if (!slot.busy or slot.stream < identifier) continue;
        state.connection.resetStream(slot.stream, h3_request_cancelled) catch {};
        state.connection.stopSending(slot.stream, h3_request_cancelled) catch {};
        requeue(p, state, slot);
    }
    return true;
}

/// Drive `Http3` over every stream the connection has reported data on, and
/// fold what comes out into the slot it belongs to.
fn drain(p: *conn.Params, state: *State) bool {
    var index: usize = 0;
    // Bounded by `readable_len`, which is bounded by the stream table.
    while (index < state.readable_len) : (index += 1) {
        const id = state.readable[index];

        // A request stream whose slot is gone is one this connection has
        // finished with: the response was recorded, or the request's bound
        // expired and the stream was reset. It must not be handed to `Http3`
        // again.
        //
        // Not a tidiness rule. A stream stays live in the transport after its
        // response is complete — our own send side is not retired until it is
        // acknowledged — so `fin` stays true and `receive` reports `finished`
        // again on every pass. The second report finds no slot and is dropped,
        // but `receive` allocates a request-table entry for whatever identifier
        // it is given *before* deciding what to say about it, and that entry is
        // only ever freed by `release`, which the dropped event never reaches.
        // The table fills, and a load generator that is working perfectly
        // starts answering `H3_EXCESSIVE_LOAD` to itself: 1.9% of requests on
        // the run that found this.
        //
        // RFC 9000 §2.1: a client-initiated bidirectional stream is `id % 4 ==
        // 0`, which is every stream this endpoint opens for a request. The
        // peer's unidirectional streams are not filtered — the control stream
        // has no slot and never will, and it is where SETTINGS and GOAWAY come
        // from.
        //
        // What it must still get is its data consumed. A stream whose slot was
        // freed by `expire` can carry the rest of a response the peer had
        // already sent — RFC 9000 §3.5 lets it skip the RESET_STREAM once
        // everything is sent — and a receive side that is never read never
        // reaches `data_read`. Streams retire in identifier order, so one such
        // stream holds back every later one, the table fills, and `issue` sees
        // `TooManyStreams` until the connection is given up.
        if (id % 4 == 0 and slotFor(state, id) == null) {
            discard(state, id);
            continue;
        }

        // A stream the connection has already given up is handled by the sweep
        // at the end of this function, not here — see it for why the sweep and
        // not this branch is the one that has to be right.
        const stream = state.connection.findStream(id) orelse continue;
        if (stream.receive_state == .reset) {
            if (slotFor(state, id)) |slot| resetBy(p, state, slot, stream.reset_code);
            continue;
        }

        const data = state.connection.readable(id);
        // Whether the FIN sits at the end of what is readable now. A
        // half-arrived frame followed by a FIN is a truncated message, and
        // `Http3` has to be told which it is looking at.
        const fin = if (stream.received.final_size) |size|
            size == stream.consumed + data.len
        else
            false;
        if (data.len == 0 and !fin) continue;

        var events: [events_per_stream_max]h3.http3.Event = undefined;
        const result = state.http3.receive(id, data, fin, &events) catch {
            // A malformed HTTP/3 message. RFC 9114 §8 makes most of these
            // connection errors, and this endpoint has no reason to be lenient
            // about a response it is measuring.
            failAll(p, state, .read);
            return false;
        };
        for (events[0..result.events]) |event| {
            if (!apply(p, state, event)) return false;
        }
        if (result.consumed > 0) {
            state.connection.consume(id, result.consumed) catch {
                failAll(p, state, .read);
                return false;
            };
        }
    }

    // A stream the transport has retired is one both halves have finished
    // with: every octet delivered, the FIN consumed, nothing more coming. That
    // is a complete response, and it is *only* visible as an absence — the
    // last octets of a body and the end of the stream can land in the same
    // pass, in which case the stream is gone before any code here reads a
    // `Http3` event off it, and there is no `finished` to wait for.
    //
    // A sweep over the slots rather than a branch inside the loop above,
    // because a stream can be retired without ever having been announced as
    // readable, and a request whose slot was only freed by its own `--timeout`
    // is a response this tool measured as a failure and the peer sent
    // correctly. Without the sweep, a 17-octet response completes and a 4 KiB
    // one hangs, because only the small one arrives whole enough to produce a
    // `finished` before the retire.
    //
    // Ordered after the drain so that a response finishing in *this* pass has
    // already had its HEADERS and DATA folded into the slot.
    for (&state.slots) |*slot| {
        if (!slot.busy) continue;
        if (state.connection.findStream(slot.stream) != null) continue;
        complete(p, state, slot);
    }

    compactReadable(state);
    return true;
}

/// Read and drop whatever a finished request's stream still holds, so its
/// receive side can complete and the stream can retire.
///
/// Only once the peer has said where the stream ends. Before that, reading
/// returns flow-control credit, and an expired request's stream would go on
/// pulling the rest of a response nobody is waiting for: at `--timeout` close
/// to the response time on 1 MiB bodies that cut completed responses by four
/// fifths. Unread, the stream's window holds the peer back until it acts on
/// our STOP_SENDING.
fn discard(state: *State, id: u64) void {
    const stream = state.connection.findStream(id) orelse return;
    if (stream.received.final_size == null) return;
    const data = state.connection.readable(id);
    if (data.len == 0) return;
    // Only `NotFound` (already retired) or a count over `readable`, which
    // this one is not; either way there is nothing left to release.
    state.connection.consume(id, data.len) catch {};
}

/// One HTTP/3 event, applied to the request it belongs to. False when the
/// event ends the connection; the failure is already counted.
fn apply(p: *conn.Params, state: *State, event: h3.http3.Event) bool {
    switch (event) {
        // The peer's SETTINGS is a connection-level fact this loop has nothing
        // to do with: it opens one stream per request and never more than
        // `--streams` of them.
        .settings => {},
        .goaway => |identifier| return goAway(p, state, identifier),
        .headers => |value| {
            const slot = slotFor(state, value.stream) orelse return true;
            slot.bytes += value.section.len;
            if (value.trailers) return true;
            const capture = if (state.collector) |c| &c.captures[slotIndex(state, slot)] else null;
            slot.status = statusOf(state, value.section, capture);
        },
        .data => |value| {
            const slot = slotFor(state, value.stream) orelse return true;
            slot.bytes += value.payload.len;
            if (state.collector) |c| c.captures[slotIndex(state, slot)].bodyBytes(c.gpa, value.payload);
        },
        .finished => |id| {
            const slot = slotFor(state, id) orelse return true;
            complete(p, state, slot);
        },
    }
    return true;
}

/// `:status` out of a QPACK field section, or null if it is not there.
///
/// Decoded rather than trusted: `Http3` hands the section over encoded because
/// the buffer a decode needs is many times the section's size and belongs to
/// the caller. Only `:status` is kept — unless `capture` is given, for a
/// workload's `response` hook, which then gets the regular fields too.
fn statusOf(state: *State, section: []const u8, capture: ?*workload.Capture) ?u16 {
    var iterator = h3.qpack.field_line.iterate(
        section,
        &state.fields,
        field_section_octets_max,
    ) catch return null;
    var status: ?u16 = null;
    // Bounded by the section, which `Http3` bounded by the advertised maximum.
    while (iterator.next() catch return status) |field| {
        if (std.mem.eql(u8, field.name, ":status")) {
            status = std.fmt.parseInt(u16, field.value, 10) catch null;
            // Without a capture, `:status` is all there is to find.
            if (capture == null) return status;
            continue;
        }
        if (capture) |c| if (field.name.len > 0 and field.name[0] != ':')
            c.field(state.collector.?.gpa, field.name, field.value);
    }
    return status;
}

fn slotIndex(state: *const State, slot: *const Slot) usize {
    return (@intFromPtr(slot) - @intFromPtr(&state.slots)) / @sizeOf(Slot);
}

/// A response that arrived whole: record it exactly as the serial path does.
fn complete(p: *conn.Params, state: *State, slot: *Slot) void {
    const io = p.io;

    // Coordinated-omission-corrected latency: measured from the time the
    // request *should* have been sent, not from when it actually went out.
    const done = conn.now(io);
    const latency_ns = done.nanoseconds - slot.scheduled.nanoseconds;
    const latency_us: u64 = if (latency_ns > 0)
        @intCast(@divTrunc(latency_ns, std.time.ns_per_us))
    else
        0;
    // A response whose HEADERS never carried a readable `:status` is not a
    // response this tool can classify. `Http3` and `fields.MessageValidator`
    // between them make that unreachable for a conforming peer; 0 lands in the
    // "non-2xx/3xx" bucket, which is the honest answer if it ever happens.
    conn.noteResponse(p, latency_us, slot.bytes, slot.status orelse 0, done.nanoseconds);
    // After the latency is taken, so the hook's cost is not the server's.
    if (state.collector) |c| {
        const index = slotIndex(state, slot);
        c.captures[index].status = slot.status orelse 0;
        c.respond(slot.seq, index) catch |err| conn.failWorkload(p, err);
    }
    release(state, slot);
}

/// Give a slot and its stream back to both layers.
fn release(state: *State, slot: *Slot) void {
    state.http3.release(slot.stream);
    slot.* = .{};
}

/// Abandon a request that outlived its bound, and *only* that request.
///
/// This is the whole difference from the serial TCP path. There a timeout is a
/// socket shutdown — abandoning the request and the connection in one act,
/// which is exact when they hold one request between them. Here the same act
/// would take every other in-flight sample with it, so the bound is spent on
/// RESET_STREAM and STOP_SENDING and the other responses go on arriving.
fn expire(p: *conn.Params, state: *State) void {
    const io = p.io;
    const nanoseconds = conn.now(io).nanoseconds;

    for (&state.slots) |*slot| {
        if (!slot.busy or slot.deadline_ns == 0) continue;
        if (nanoseconds < slot.deadline_ns) continue;

        // Best effort: a peer that will not take the frames is a peer this
        // request was already lost to.
        state.connection.resetStream(slot.stream, h3_request_cancelled) catch {};
        state.connection.stopSending(slot.stream, h3_request_cancelled) catch {};

        if (slot.deadline_co) {
            conn.noteDeadline(p);
        } else {
            conn.noteTimeout(p, io, slot.scheduled);
        }
        release(state, slot);
    }
}

/// A request whose stream the peer reset. RFC 9114 §4.1.1: one rejected with
/// `H3_REQUEST_REJECTED` was not processed at all and may be sent again, so
/// it is retried; any other code is the peer failing it.
fn resetBy(p: *conn.Params, state: *State, slot: *Slot, code: u64) void {
    if (code == h3_request_rejected) {
        requeue(p, state, slot);
        return;
    }
    release(state, slot);
    conn.noteError(p, .read);
}

/// The peer stopped reading a request stream. True when the stream had a
/// request on it.
fn stopped(p: *conn.Params, state: *State, stream: u64, code: u64) bool {
    const slot = slotFor(state, stream) orelse return false;
    if (code == h3_request_rejected) {
        // A rejection can arrive as STOP_SENDING ahead of the reset that
        // carries the same code, and it means the same thing.
        requeue(p, state, slot);
    } else if (code == h3_no_error) {
        // RFC 9114 §4.1: a server may answer before it has read the whole
        // request and then stop reading it with H3_NO_ERROR. The response is
        // still coming, and the slot stays to receive it. quic-go does this
        // after every handler that leaves the body unread, which made every
        // `--http3 -b` against Caddy a write error.
    } else {
        release(state, slot);
        conn.noteError(p, .write);
    }
    return true;
}

/// Every in-flight request, charged to one error kind. The connection is going
/// away and these responses are never arriving. Returns how many there were.
fn abandonAll(p: *conn.Params, state: *State, kind: conn.ErrorKind) u32 {
    var abandoned: u32 = 0;
    for (&state.slots) |*slot| {
        if (!slot.busy) continue;
        conn.noteError(p, kind);
        release(state, slot);
        abandoned += 1;
    }
    return abandoned;
}

/// The connection failed. N requests in flight is N errors, the same count the
/// HTTP/2 path makes, so `--max-error-rate` reads alike on both. A failure with
/// nothing in flight is still one, or a connection failing between requests
/// would never show up at all.
fn failAll(p: *conn.Params, state: *State, kind: conn.ErrorKind) void {
    if (abandonAll(p, state, kind) == 0) conn.noteError(p, kind);
}

/// Empty the transport's event queue. The one event this loop must act on is
/// `stream_readable`; the rest are recorded by the connection itself.
fn pollTransport(p: *conn.Params, state: *State) bool {
    // Bounded rather than "until null": a queue that refills as fast as it is
    // drained is a bug this loop should not turn into a hang.
    for (0..events_per_poll_max) |_| {
        const event = state.connection.poll() orelse return true;
        switch (event) {
            .stream_readable => |id| noteReadable(state, id),
            .stream_reset => |value| {
                if (slotFor(state, value.stream)) |slot| resetBy(p, state, slot, value.code);
            },
            .stream_stopped => |value| _ = stopped(p, state, value.stream, value.code),
            .closed => |value| {
                // Before the handshake completed, the peer refused the
                // connection rather than the requests queued behind it: a
                // connect failure, charged the way a handshake timeout is.
                if (!handshakeCompleted(state)) {
                    noteRefused(p, state);
                    return false;
                }
                // Requests still in flight are lost whatever the code says.
                // The close itself is a failure only when it names one: a
                // server shutting down cleanly — after a GOAWAY, or retiring
                // an idle connection — has done nothing wrong.
                const clean = value.code == if (value.application) h3_no_error else 0;
                if (clean) {
                    _ = abandonAll(p, state, .read);
                } else {
                    failAll(p, state, .read);
                }
                return false;
            },
            // `overflowed` means events were produced faster than this loop
            // polled, which cannot happen while the queue is drained every
            // pass. A dropped `stream_readable` would strand a response, so
            // the connection is retired rather than left to time out one
            // request at a time.
            .overflowed => {
                failAll(p, state, .read);
                return false;
            },
            .handshake_confirmed, .stream_delivered, .key_updated, .packets_lost => {},
        }
    }
    return true;
}

/// Tell the peer an attempt is being given up, then leave it.
///
/// TCP does this without being asked: closing the socket sends a FIN or RST,
/// and the server's state for the connection goes with it. A QUIC client that
/// just stops talking leaves the server holding the connection until its own
/// idle or handshake timeout, and a server with a bounded pool turns new
/// connections away meanwhile. On c1k-h3, zoxy's 1,024 QUIC slots ran out
/// with 1,000 connections offered, which only attempts zrk had already given
/// up can explain, and it turned 10.1M connection attempts away.
///
/// RFC 9000 §10.2's immediate close, NO_ERROR (§20.1) because nothing on the
/// peer's side failed, at every level this endpoint has keys for. Sent once
/// and not waited on: the socket closes next, so a lost close costs the peer
/// no more than silence did before.
fn abandon(p: *conn.Params, state: *State, socket: *net.Socket, now_ns: u64) void {
    state.connection.close(.no_error);
    _ = flush(p, state, socket, now_ns);
}

/// Build and send datagrams until the connection has nothing more.
fn flush(p: *conn.Params, state: *State, socket: *net.Socket, now_ns: u64) bool {
    for (0..flush_datagrams_max) |_| {
        const octets = state.connection.send(&state.datagram, now_ns) catch {
            failAll(p, state, .write);
            return false;
        };
        if (octets == 0) return true;
        socket.send(p.io, &p.address, state.datagram[0..octets]) catch {
            // A datagram the kernel would not take — a full socket buffer under
            // load, most often — is a lost packet, which is the one failure
            // QUIC is built to absorb: `Recovery` will declare it lost and send
            // it again. Killing the connection over it would turn a moment of
            // local backpressure into every in-flight request failing, and
            // counting it as a write error would report the target as failing
            // when the send never left this machine.
            return true;
        };
    }
    return true;
}

/// How long the loop may sleep: the earliest of the next scheduled send, the
/// transport's own timer, the earliest in-flight bound, the run's end, and the
/// idle slice that keeps `stop` responsive.
fn waitFor(
    p: *conn.Params,
    state: *State,
    anchor: *?Io.Timestamp,
    send_index: u64,
    origin: Io.Timestamp,
) u64 {
    const io = p.io;
    const t = conn.now(io);

    var wake: i128 = t.nanoseconds + idle_slice_ns;
    if (p.end.nanoseconds < wake) wake = p.end.nanoseconds;

    if (state.connection.timeout()) |at| {
        const absolute = origin.nanoseconds + @as(i128, at);
        if (absolute < wake) wake = absolute;
    }

    // The next send, but only if there is somewhere to put it. A schedule that
    // has run ahead of the slot table is not a reason to spin: the wake that
    // matters then is the one that frees a slot, which is a response or a
    // deadline, both of which are below.
    const depth = @min(p.streams, requests_max);
    if (state.connection.state == .established and
        busySlots(state) < depth and
        p.schedule != .closed)
    {
        if (anchor.*) |base| {
            const offset = p.schedule.offsetNs(send_index, p.phase);
            const scheduled = base.nanoseconds + @as(i128, @intCast(offset));
            if (scheduled < wake) wake = scheduled;
        } else {
            // Nothing has been anchored yet, so the first send is due the
            // moment the connection is usable.
            wake = t.nanoseconds;
        }
    }

    for (&state.slots) |*slot| {
        if (!slot.busy or slot.deadline_ns == 0) continue;
        if (@as(i128, slot.deadline_ns) < wake) wake = slot.deadline_ns;
    }

    if (wake <= t.nanoseconds) return 0;
    return @intCast(wake - t.nanoseconds);
}

// ------------------------------------------------------------- slot plumbing

fn freeSlot(state: *State) ?*Slot {
    for (&state.slots) |*slot| {
        if (!slot.busy) return slot;
    }
    return null;
}

fn busySlots(state: *State) u32 {
    var count: u32 = 0;
    for (&state.slots) |*slot| {
        if (slot.busy) count += 1;
    }
    return count;
}

fn slotFor(state: *State, id: u64) ?*Slot {
    for (&state.slots) |*slot| {
        if (slot.busy and slot.stream == id) return slot;
    }
    return null;
}

/// Remember a stream the transport says has data, without letting the list
/// grow past the table it indexes.
fn noteReadable(state: *State, id: u64) void {
    for (state.readable[0..state.readable_len]) |seen| {
        if (seen == id) return;
    }
    if (state.readable_len == state.readable.len) return;
    state.readable[state.readable_len] = id;
    state.readable_len += 1;
}

/// Drop the identifiers whose streams are gone, so the list does not fill up
/// and start refusing new ones.
fn compactReadable(state: *State) void {
    var kept: usize = 0;
    // Bounded by `readable_len`.
    for (state.readable[0..state.readable_len]) |id| {
        if (state.connection.findStream(id) == null) continue;
        state.readable[kept] = id;
        kept += 1;
    }
    state.readable_len = kept;
}

fn elapsed(io: Io, origin: Io.Timestamp) u64 {
    const t = conn.now(io);
    const delta = t.nanoseconds - origin.nanoseconds;
    return if (delta > 0) @intCast(delta) else 0;
}

const testing = std.testing;
const zio = @import("zio");
const hdr = @import("hdr.zig");

/// Build one control message the way the kernel actually does.
///
/// "The way a kernel would" is the whole point: a fixture built as `CMSG_LEN(2)`
/// because the parser reads two octets would agree with the parser and with
/// nothing else. `udp_cmsg_recv` puts an `int` here — verified against a live
/// socket: `cmsg_len=20`, payload `b0 04 00 00` for a segment size of 1200 —
/// and a fixture that says otherwise is a test asserting a bug.
fn testControl(
    buffer: []align(@alignOf(usize)) u8,
    level: i32,
    kind: i32,
    payload: u32,
    /// Overridden so a test can express a length the kernel would never write.
    length: ?usize,
) []u8 {
    const linux = std.os.linux;
    const header: *align(@alignOf(usize)) linux.cmsghdr = @ptrCast(@alignCast(buffer.ptr));
    const real = cmsgAlign(@sizeOf(linux.cmsghdr)) + @sizeOf(u32);
    header.* = .{ .len = length orelse real, .level = level, .type = kind };
    @memcpy(
        buffer[cmsgAlign(@sizeOf(linux.cmsghdr))..][0..@sizeOf(u32)],
        std.mem.asBytes(&payload),
    );
    return buffer[0..cmsgAlign(real)];
}

/// An `IncomingMessage` as a read would leave it.
fn testMessage(data: []u8, control: []u8, truncated: bool) net.IncomingMessage {
    return .{
        .from = undefined,
        .data = data,
        .control = control,
        .flags = .{
            .eor = false,
            .trunc = truncated,
            .ctrunc = false,
            .oob = false,
            .errqueue = false,
        },
    };
}

test "a coalesced read reports the size its segments were built from" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var buffer: [control_octets]u8 align(@alignOf(usize)) = @splat(0);

    const control = testControl(&buffer, linux.IPPROTO.UDP, linux.UDP.GRO, 1452, null);
    try testing.expectEqual(@as(?usize, 1452), segmentOctets(control));

    // The octets a live kernel wrote, byte for byte, so this test fails if the
    // payload is ever read at the wrong width again — including on a
    // big-endian target, where taking the low half would read zero.
    var raw: [24]u8 align(@alignOf(usize)) = .{
        0x14, 0, 0, 0, 0, 0, 0, 0, // cmsg_len = 20
        0x11, 0, 0, 0, //             level = IPPROTO_UDP
        0x68, 0, 0, 0, //             type  = UDP_GRO
        0xb0, 0x04, 0, 0, //          gso_size = 1200, as an int
        0xaa, 0xaa, 0xaa, 0xaa, //    padding
    };
    if (builtin.cpu.arch.endian() == .little) {
        try testing.expectEqual(@as(?usize, 1200), segmentOctets(&raw));
    }

    // And a payload whose high octets are not zero, which is the only way a
    // little-endian machine can tell a four-octet read from a two-octet one:
    // the low half of this is 4464. Not a size any kernel sends — the point is
    // the width this parser reads, not the value.
    const wide = testControl(&buffer, linux.IPPROTO.UDP, linux.UDP.GRO, 70_000, null);
    try testing.expectEqual(@as(?usize, 70_000), segmentOctets(wide));

    // No control message is the ordinary case — a kernel that does not
    // coalesce, or one that declined the socket option — and has to read as
    // "one datagram" rather than as an error.
    try testing.expectEqual(@as(?usize, null), segmentOctets(&.{}));
}

test "a control message this loop cannot trust is no segment size" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var buffer: [control_octets]u8 align(@alignOf(usize)) = @splat(0);

    // Somebody else's message, walked past rather than misread.
    const other = testControl(&buffer, linux.IPPROTO.IP, 8, 1452, null);
    try testing.expectEqual(@as(?usize, null), segmentOctets(other));

    // A length that does not cover its own header, which is the step that
    // would not advance — a walk trusting it would never terminate.
    const short = testControl(&buffer, linux.IPPROTO.UDP, linux.UDP.GRO, 1452, 4);
    try testing.expectEqual(@as(?usize, null), segmentOctets(short));

    // A header claiming room for a two-octet payload where four are read. The
    // bound has to come from *this* message rather than from the buffer, or
    // the read reaches into whatever follows.
    const narrow = testControl(&buffer, linux.IPPROTO.UDP, linux.UDP.GRO, 1452, cmsgAlign(@sizeOf(linux.cmsghdr)) + 2);
    try testing.expectEqual(@as(?usize, null), segmentOctets(narrow));

    // A length running past the buffer, which is how a cmsg walk reads its way
    // off the end of what the kernel wrote.
    const over = testControl(&buffer, linux.IPPROTO.UDP, linux.UDP.GRO, 1452, control_octets * 2);
    try testing.expectEqual(@as(?usize, null), segmentOctets(over));

    // And a length near the top of the range, where `offset + len` wraps in
    // the build that ships and the guard becomes the defect it guards against.
    const huge = testControl(&buffer, linux.IPPROTO.UDP, linux.UDP.GRO, 1452, std.math.maxInt(usize) - 3);
    try testing.expectEqual(@as(?usize, null), segmentOctets(huge));

    // Zero would make the split consume nothing and spin.
    const zero = testControl(&buffer, linux.IPPROTO.UDP, linux.UDP.GRO, 0, null);
    try testing.expectEqual(@as(?usize, null), segmentOctets(zero));

    // And a buffer too short to hold a header at all.
    try testing.expectEqual(@as(?usize, null), segmentOctets(buffer[0..4]));
}

test "a burst splits into the datagrams it was coalesced from" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var control: [control_octets]u8 align(@alignOf(usize)) = @splat(0);
    var data: [9600]u8 = @splat(0);

    const segment: usize = 1200;
    const encoded = testControl(&control, linux.IPPROTO.UDP, linux.UDP.GRO, @intCast(segment), null);

    for ([_]usize{ 1, 1200, 1201, 8800, 9600 }) |total| {
        var burst = burstOf(testMessage(data[0..total], encoded, false));
        var count: usize = 0;
        var seen: usize = 0;
        while (burst.next()) |datagram| {
            try testing.expect(datagram.len > 0);
            try testing.expect(datagram.len <= segment);
            seen += datagram.len;
            count += 1;
            // Every segment but the last is exactly the reported size.
            if (seen < total) try testing.expectEqual(segment, datagram.len);
        }
        try testing.expectEqual(total, seen);
        try testing.expectEqual((total + segment - 1) / segment, count);
    }

    // No control message: the whole buffer is one datagram.
    var single = burstOf(testMessage(data[0..1500], &.{}, false));
    try testing.expectEqual(@as(usize, 1500), single.next().?.len);
    try testing.expectEqual(@as(?[]u8, null), single.next());
}

test "a truncated read gives up the fragment rather than passing it on" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var control: [control_octets]u8 align(@alignOf(usize)) = @splat(0);
    var data: [9600]u8 = @splat(0);
    const segment: usize = 1200;
    const encoded = testControl(&control, linux.IPPROTO.UDP, linux.UDP.GRO, @intCast(segment), null);

    // Three whole segments and half of a fourth. The half is not a datagram,
    // and handing it on would be handing QUIC a packet that cannot
    // authenticate — discarded there without a word, rather than here with a
    // reason.
    var burst = burstOf(testMessage(data[0 .. 3 * segment + 600], encoded, true));
    var count: usize = 0;
    while (burst.next()) |datagram| : (count += 1) {
        try testing.expectEqual(segment, datagram.len);
    }
    try testing.expectEqual(@as(usize, 3), count);

    // And an uncoalesced read that was truncated is one incomplete datagram,
    // so there is nothing to keep at all.
    var lone = burstOf(testMessage(data[0..900], &.{}, true));
    try testing.expectEqual(@as(?[]u8, null), lone.next());
}

test "a connection's transport state is a bounded, allocation-free block" {
    // The whole point of `h3` being comptime-sized: `-c 100` costs exactly a
    // hundred of these and nothing else, so a run's memory is knowable before
    // it starts. The bound is generous — this is a guard against a limit above
    // being raised without anyone noticing what it multiplies by.
    try testing.expect(footprint_octets < 4 * 1024 * 1024);
}

test "the request frame is a HEADERS frame that fits one stream write" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    const parsed = try cli.parse(arena.allocator(), &[_][]const u8{
        "--http3", "--insecure", "https://example.com/hello",
    });
    const frame = try buildRequest(arena.allocator(), &parsed.config);

    try testing.expect(frame.len <= request_octets_max);
    // RFC 9114 §7.2.2: a HEADERS frame's type is 0x01, and it is the first
    // octet here because the frame's own header comes first.
    try testing.expectEqual(@as(u8, 0x01), frame[0]);
}

test "a request body rides in a DATA frame after the header block" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    const parsed = try cli.parse(arena.allocator(), &[_][]const u8{
        "--http3", "--insecure", "-m", "POST", "-b", "hello", "https://example.com/",
    });
    const frame = try buildRequest(arena.allocator(), &parsed.config);

    // The body's octets are on the wire verbatim, after a DATA header the
    // frame layer wrote; finding them is enough to say the two frames were
    // concatenated rather than one overwriting the other.
    try testing.expect(std.mem.indexOf(u8, frame, "hello") != null);
}

/// A connection's bookkeeping with no socket under it, for the tests that
/// drive the GOAWAY and rejection paths by hand. The transport is built but
/// never handshakes, so the stream resets those paths send are refused — they
/// are best effort, and what is under test is what happens to the slots.
const Fixture = struct {
    rt: *zio.Runtime,
    state: *State,
    histogram: hdr.Histogram,
    counters: conn.Counters = .{},
    stop: std.atomic.Value(bool) = .init(false),
    params: conn.Params = undefined,

    fn create() !*Fixture {
        const self = try testing.allocator.create(Fixture);
        errdefer testing.allocator.destroy(self);
        self.* = .{
            .rt = undefined,
            .state = try testing.allocator.create(State),
            .histogram = try hdr.Histogram.init(testing.allocator, 1, 3_600_000_000, 3),
        };
        self.rt = try zio.Runtime.init(testing.allocator, .{});
        self.state.init();
        const ids: [2 * connection_id_octets]u8 = @splat(0x5a);
        self.state.connection = .init(.{
            .side = .client,
            .original_destination = try quic.ConnectionId.init(ids[0..connection_id_octets]),
            .source = try quic.ConnectionId.init(ids[connection_id_octets..]),
        });
        self.state.http3 = .init(.client);
        const io = self.rt.io();
        self.params = .{
            .io = io,
            .address = try net.IpAddress.parse("127.0.0.1", 443),
            .host = "127.0.0.1",
            .request = "",
            .http3 = true,
            .is_tls = true,
            .insecure = true,
            .schedule = .closed,
            .timeout_ns = 0,
            .end = conn.now(io),
            .stop = &self.stop,
            .histogram = &self.histogram,
            .counters = &self.counters,
        };
        return self;
    }

    fn destroy(self: *Fixture) void {
        self.histogram.deinit();
        self.rt.deinit();
        // A test that ran `begin` left a zssl client holding libcrypto state,
        // which `testing.allocator` cannot see leak.
        self.state.deinit();
        testing.allocator.destroy(self.state);
        testing.allocator.destroy(self);
    }

    /// Put a request in flight on `stream`, scheduled `at` nanoseconds in.
    fn inFlight(self: *Fixture, stream: u64, at: i96) *Slot {
        const slot = freeSlot(self.state).?;
        slot.* = .{ .busy = true, .stream = stream, .scheduled = .{ .nanoseconds = at } };
        return slot;
    }
};

test "a GOAWAY retries what the peer never processed and leaves the rest to finish" {
    const f = try Fixture.create();
    defer f.destroy();

    _ = f.inFlight(8, 100);
    _ = f.inFlight(12, 200);
    _ = f.inFlight(16, 300);

    // RFC 9114 §5.2: 12 and 16 are at or past the identifier, so the peer
    // did not and will not process them. 8 is below it, and still the
    // peer's to answer.
    try testing.expect(goAway(&f.params, f.state, 12));

    try testing.expectEqual(@as(?u64, 12), f.state.goaway);
    try testing.expectEqual(@as(usize, 1), busySlots(f.state));
    try testing.expect(slotFor(f.state, 8) != null);
    // Retried, not charged — and in the order they were scheduled, carrying
    // the time they were due rather than the time of the retry.
    try testing.expectEqual(@as(u64, 0), f.counters.read_errors);
    try testing.expectEqual(@as(usize, 2), f.state.retry_len);
    try testing.expectEqual(@as(i96, 200), f.state.retry[0].scheduled.nanoseconds);
    try testing.expectEqual(@as(i96, 300), f.state.retry[1].scheduled.nanoseconds);
}

test "a GOAWAY naming anything but a client request stream is a connection error" {
    const f = try Fixture.create();
    defer f.destroy();

    _ = f.inFlight(0, 100);

    // §7.2.6: from a server the identifier is a client-initiated
    // bidirectional stream. 2 is a client unidirectional one.
    try testing.expect(!goAway(&f.params, f.state, 2));
    try testing.expectEqual(@as(usize, 0), busySlots(f.state));
    try testing.expectEqual(@as(usize, 0), f.state.retry_len);
    // The in-flight request, and nothing more for the connection: N in
    // flight is N errors, as on HTTP/2.
    try testing.expectEqual(@as(u64, 1), f.counters.read_errors);
}

test "a connection failing with nothing in flight is still one error" {
    const f = try Fixture.create();
    defer f.destroy();

    try testing.expect(!goAway(&f.params, f.state, 2));
    try testing.expectEqual(@as(u64, 1), f.counters.read_errors);
}

test "STOP_SENDING with H3_NO_ERROR leaves the request waiting for its response" {
    const f = try Fixture.create();
    defer f.destroy();

    _ = f.inFlight(0, 100);
    // RFC 9114 §4.1: a server may answer early and stop reading the request.
    try testing.expect(stopped(&f.params, f.state, 0, h3_no_error));
    try testing.expect(slotFor(f.state, 0) != null);
    try testing.expectEqual(@as(u64, 0), f.counters.write_errors);

    // Any other code is the peer failing it.
    _ = f.inFlight(4, 200);
    try testing.expect(stopped(&f.params, f.state, 4, h3_request_cancelled));
    try testing.expect(slotFor(f.state, 4) == null);
    try testing.expectEqual(@as(u64, 1), f.counters.write_errors);
}

test "a request the peer rejected is retried once, then charged" {
    const f = try Fixture.create();
    defer f.destroy();

    // §4.1.1: H3_REQUEST_REJECTED means no part of the request was
    // processed, so it may go out again.
    resetBy(&f.params, f.state, f.inFlight(0, 100), h3_request_rejected);
    try testing.expectEqual(@as(usize, 1), f.state.retry_len);
    try testing.expectEqual(@as(u64, 0), f.counters.read_errors);

    // Its second attempt is marked as one. Refused again, it is an error —
    // otherwise a peer rejecting everything would be a run reporting nothing.
    const again = f.inFlight(4, 100);
    again.retried = true;
    resetBy(&f.params, f.state, again, h3_request_rejected);
    try testing.expectEqual(@as(usize, 1), f.state.retry_len);
    try testing.expectEqual(@as(u64, 1), f.counters.read_errors);

    // Any other code is the peer failing the request, first attempt or not.
    resetBy(&f.params, f.state, f.inFlight(8, 100), h3_request_cancelled);
    try testing.expectEqual(@as(usize, 1), f.state.retry_len);
    try testing.expectEqual(@as(u64, 2), f.counters.read_errors);
}

test "retries go out oldest first and do not advance the schedule" {
    const f = try Fixture.create();
    defer f.destroy();

    // Handed over out of order, as a GOAWAY walking the slot table would.
    requeue(&f.params, f.state, f.inFlight(4, 200));
    requeue(&f.params, f.state, f.inFlight(0, 100));
    try testing.expectEqual(@as(i96, 100), f.state.retry[0].scheduled.nanoseconds);

    var send_index: u64 = 7;
    advance(f.state, &send_index, true);
    try testing.expectEqual(@as(u64, 7), send_index);
    try testing.expectEqual(@as(usize, 1), f.state.retry_len);
    try testing.expectEqual(@as(i96, 200), f.state.retry[0].scheduled.nanoseconds);

    advance(f.state, &send_index, false);
    try testing.expectEqual(@as(u64, 8), send_index);
    try testing.expectEqual(@as(usize, 1), f.state.retry_len);
}

test "the handshake gets two timeouts, as TCP's connect and TLS handshake do" {
    try testing.expectEqual(@as(u64, 2 * std.time.ns_per_s), handshakeBound(std.time.ns_per_s));
    try testing.expectEqual(handshake_deadline_ns, handshakeBound(0));
}

test "a reconnect waits 5 ms and less than one timeout more" {
    const ms = std.time.ns_per_ms;
    const s = std.time.ns_per_s;
    try testing.expectEqual(@as(i96, 5 * ms), reconnectPause(s, 0).nanoseconds);
    try testing.expectEqual(@as(i96, 5 * ms + s - 1), reconnectPause(s, s - 1).nanoseconds);
    try testing.expectEqual(@as(i96, 5 * ms), reconnectPause(s, s).nanoseconds);
    try testing.expect(reconnectPause(200 * ms, std.math.maxInt(u64)).nanoseconds < 205 * ms);
    // With no --timeout, the share is of a second.
    try testing.expect(reconnectPause(0, std.math.maxInt(u64)).nanoseconds < 5 * ms + s);
}

/// What `silent` has been sent since it was last read: the datagrams from the
/// first source port among them, and those from any other.
fn drainSilent(io: Io, silent: *const net.Socket) !struct { first: u32, other: u32 } {
    var buffer: [2048]u8 = undefined;
    var first_port: ?u16 = null;
    var first: u32 = 0;
    var other: u32 = 0;
    while (true) {
        const message = silent.receiveTimeout(io, &buffer, .{ .duration = .{
            .raw = Io.Duration.fromMilliseconds(20),
            .clock = .awake,
        } }) catch |err| switch (err) {
            error.Timeout => break,
            else => return err,
        };
        const port = message.from.getPort();
        if (first_port == null) first_port = port;
        if (port == first_port.?) first += 1 else other += 1;
    }
    return .{ .first = first, .other = other };
}

test "a silent peer hears one ClientHello, then a CONNECTION_CLOSE after two timeouts" {
    const f = try Fixture.create();
    defer f.destroy();
    const io = f.params.io;
    const ms = std.time.ns_per_ms;

    // A peer that reads nothing and answers nothing, so the handshake can only
    // run out of time.
    const loopback = try net.IpAddress.parse("127.0.0.1", 0);
    var silent = try loopback.bind(io, .{ .mode = .dgram });
    defer silent.close(io);
    f.params.address = silent.address;
    f.params.timeout_ns = 100 * ms;
    f.params.h3_state = f.state;
    // A classical offer, so the ClientHello fits one datagram and "one" below
    // is exact; the default's hybrid share takes two (see the next test).
    const defaults: tlsmod.Options = .{};
    f.params.tls = .init(defaults.cipher_suites, &.{.x25519});

    // The run ends at 150 ms: past one timeout, inside two. Nothing is
    // charged, and what reached the peer is the ClientHello alone, one
    // datagram, since the first probe timeout is a second away (RFC 9002
    // §6.2.2's 333 ms initial RTT). 3.0.3 sent 13 here: it took every wake of
    // the loop, one each `idle_slice_ns`, for the loss timer firing.
    f.params.end = .{ .nanoseconds = conn.now(io).nanoseconds + 150 * ms };
    run(&f.params);
    try testing.expectEqual(@as(u64, 0), f.counters.connect_errors);
    const hello = try drainSilent(io, &silent);
    try testing.expectEqual(@as(u32, 1), hello.first);
    try testing.expectEqual(@as(u32, 0), hello.other);

    // At 300 ms the attempt is given up at 200, and the peer is told: one
    // datagram more from that attempt's port than the ClientHello took, and
    // with no probe due yet, nothing else can be it.
    f.params.end = .{ .nanoseconds = conn.now(io).nanoseconds + 300 * ms };
    run(&f.params);
    try testing.expectEqual(@as(u64, 1), f.counters.connect_errors);
    const given_up = try drainSilent(io, &silent);
    try testing.expectEqual(hello.first + 1, given_up.first);
}

test "the default ClientHello, with its post-quantum share, is two Initial datagrams and no more" {
    const f = try Fixture.create();
    defer f.destroy();
    const io = f.params.io;
    const ms = std.time.ns_per_ms;

    const loopback = try net.IpAddress.parse("127.0.0.1", 0);
    var silent = try loopback.bind(io, .{ .mode = .dgram });
    defer silent.close(io);
    f.params.address = silent.address;
    f.params.timeout_ns = 100 * ms;
    f.params.h3_state = f.state;

    // X25519MLKEM768's 1,216-octet share and X25519's beside it put the
    // hello past one datagram, so the default offer costs a second one —
    // the price of the hybrid on the wire, and nothing beyond it: no probe is
    // due inside 150 ms, the same as above.
    f.params.end = .{ .nanoseconds = conn.now(io).nanoseconds + 150 * ms };
    run(&f.params);
    try testing.expectEqual(@as(u64, 0), f.counters.connect_errors);
    const hello = try drainSilent(io, &silent);
    try testing.expectEqual(@as(u32, 2), hello.first);
    try testing.expectEqual(@as(u32, 0), hello.other);
}
