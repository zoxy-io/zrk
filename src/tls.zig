//! TLS transport helpers layered over a plain `net.Stream`.
//!
//! `CaStore` holds the system CA bundle, loaded once and shared (read-mostly)
//! across all connections. `State` is a per-connection, pinned block of buffers
//! plus the TLS engine; it wraps a connected stream and exposes the decrypted
//! reader/writer that the HTTP layer talks to.
//!
//! ## Why zssl, and what this file therefore owns
//!
//! zssl is sans-I/O: it takes whole TLS records in and hands bytes out, and
//! owns no socket, no allocator and no entropy. That is the reason it can be
//! audited, and the reason this file is not a thin wrapper — everything zssl
//! deliberately declines to do lands here:
//!
//!   * **The `std.Io` adapter.** `Reader`/`Writer` below implement the two
//!     vtables zrk's HTTP layers consume, over a record buffer this file
//!     pumps from the socket.
//!   * **Trust.** zssl proves *possession* — that the peer holds the key its
//!     leaf certificate names. Proving *identity* — that the chain builds to
//!     a system anchor and the name matches — is the embedder's, and
//!     `verifyChain` below is zrk's answer, over `std.crypto.Certificate`.
//!     That is the same split `std.crypto.tls.Client` makes internally; here
//!     it is visible, which is the point.
//!   * **Entropy.** zssl draws none, so each handshake takes 64 bytes from
//!     `io.random`.
//!
//! ALPN is why any of this exists rather than `std.crypto.tls`: HTTP/2 over
//! TLS is selected by it (RFC 9113 §3.2), and `std.crypto.tls` has none, which
//! would confine `--http2` to cleartext.
//!
//! Nothing here imposes a timeout; the right mechanism is `std.Io`
//! cancellation, and when `connection.zig` arms it — around the HTTP/2
//! preface, and through `Watchdog` once the transport is up — shutting the
//! socket down surfaces here as a transport error.
//!
//! The handshake itself is *not* covered by either: a peer that completes the
//! TCP connect and then never sends a ServerHello pins the connection's
//! coroutine past the run's end. That gap is noted here rather than papered
//! over.

const std = @import("std");
const Io = std.Io;
const net = std.Io.net;
const Certificate = std.crypto.Certificate;
const zssl = @import("zssl");

/// The system trust store, loaded once and shared by all connections.
///
/// Rescanning the OS trust store on every handshake would be fine for a
/// program that opens one connection and wrong for one that opens thousands,
/// so it is loaded once and then only read. Never mutated after `load`, which
/// is why nothing below takes the lock to read it.
pub const CaStore = struct {
    bundle: Certificate.Bundle,

    pub fn load(gpa: std.mem.Allocator, io: Io) !CaStore {
        var bundle: Certificate.Bundle = .empty;
        try bundle.rescan(gpa, io, Io.Timestamp.now(io, .real));
        return .{ .bundle = bundle };
    }

    pub const LoadFileError = error{
        CaFileNotFound,
        CaFileAccessDenied,
        /// Not a PEM bundle `std.crypto.Certificate.Bundle` could read.
        CaFileMalformed,
        /// The file parsed and held no certificate still in date — which
        /// `Bundle` skips rather than refuses, so without this a stale CA
        /// would turn into a run of verification failures with no reason.
        CaFileHasNoCertificates,
        OutOfMemory,
    };

    /// `--tls-cacert`: trust the PEM certificates in `path` and nothing else.
    ///
    /// *Instead of* the system store, the way curl's `--cacert` is: a
    /// private CA is the reason to pass one, and adding it to the system
    /// anchors would let a public certificate for the same name through on
    /// a run that meant to pin the private one.
    pub fn loadFile(gpa: std.mem.Allocator, io: Io, path: []const u8) LoadFileError!CaStore {
        var bundle: Certificate.Bundle = .empty;
        errdefer bundle.deinit(gpa);
        bundle.addCertsFromFilePath(gpa, io, Io.Timestamp.now(io, .real), Io.Dir.cwd(), path) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.FileNotFound => error.CaFileNotFound,
            error.AccessDenied, error.PermissionDenied => error.CaFileAccessDenied,
            else => error.CaFileMalformed,
        };
        if (bundle.map.count() == 0) return error.CaFileHasNoCertificates;
        return .{ .bundle = bundle };
    }

    pub fn deinit(self: *CaStore, gpa: std.mem.Allocator) void {
        self.bundle.deinit(gpa);
    }
};

/// Matching the cleartext path's buffers in `connection.zig`, so the two
/// transports frame identically and a response that fits one fits the other.
const read_buffer_bytes = 16 * 1024;
const write_buffer_bytes = 8 * 1024;

/// Must hold the server's whole certificate flight. zssl asserts a floor of
/// 8 KiB; real chains with a 4096-bit RSA leaf and two intermediates clear
/// that but not by much, so this is doubled from the floor rather than set at
/// it.
pub const reassembly_bytes = 16 * 1024;

/// One whole record, which is what `handleRecord` and `sendApplicationData`
/// both need to write into.
const out_bytes = zssl.ClientHandshake.out_bytes_min;

pub const CipherSuite = zssl.cipher_suite.CipherSuite;

/// What the ClientHello offers: the `--tls-*` flags, resolved. Shared by
/// both engines, so a flag means the same thing over TCP and QUIC.
pub const Options = struct {
    /// In preference order, each at most once (zssl asserts both).
    cipher_suites: []const CipherSuite = &zssl.cipher_suite.offer_default,
    /// In preference order, each at most once.
    groups: []const Group = &groups_default,
    /// What the first ClientHello carries a share for: `keyShares(groups)`,
    /// held here because zssl borrows the slice for the whole handshake and
    /// an `Options` outlives every handshake made under it. Set through
    /// `init`, which is what keeps it a subset of `groups` — zssl asserts it.
    key_share_storage: [2]Group = .{ .x25519_mlkem768, .x25519 },
    key_share_len: u8 = 2,

    pub fn init(cipher_suites: []const CipherSuite, groups: []const Group) Options {
        var options: Options = .{ .cipher_suites = cipher_suites, .groups = groups };
        options.key_share_len = @intCast(keyShares(groups, &options.key_share_storage).len);
        return options;
    }

    pub fn keyShareGroups(self: *const Options) []const Group {
        return self.key_share_storage[0..self.key_share_len];
    }
};

/// A suite's IANA name (RFC 8446 §B.4): how `--tls-ciphers` takes it, and
/// how the report prints it, so the one can be pasted into the other.
pub fn suiteName(suite: CipherSuite) []const u8 {
    return switch (suite) {
        .aes_128_gcm_sha256 => "TLS_AES_128_GCM_SHA256",
        .aes_256_gcm_sha384 => "TLS_AES_256_GCM_SHA384",
        .chacha20_poly1305_sha256 => "TLS_CHACHA20_POLY1305_SHA256",
    };
}

/// The suite `name` spells, in any case, or null.
pub fn parseSuite(name: []const u8) ?CipherSuite {
    for (std.enums.values(CipherSuite)) |suite| {
        if (std.ascii.eqlIgnoreCase(name, suiteName(suite))) return suite;
    }
    return null;
}

/// The key-exchange groups zssl can negotiate (RFC 8446 §4.2.7), by wire
/// code point.
pub const Group = enum(u16) {
    /// ML-KEM-768 and X25519 together (RFC 10024, which was
    /// draft-ietf-tls-ecdhe-mlkem): secure if either is, which is how
    /// post-quantum key exchange is deployed.
    x25519_mlkem768 = 0x11ec,
    x25519 = 0x001d,
    secp256r1 = 0x0017,
    secp384r1 = 0x0018,

    /// The IANA registry's spelling, which OpenSSL's `-groups` also takes.
    pub fn name(group: Group) []const u8 {
        return switch (group) {
            .x25519_mlkem768 => "X25519MLKEM768",
            .x25519 => "x25519",
            .secp256r1 => "secp256r1",
            .secp384r1 => "secp384r1",
        };
    }

    /// Whether the exchange resists a quantum adversary.
    pub fn postQuantum(group: Group) bool {
        return group == .x25519_mlkem768;
    }
};

/// The group `name` spells, in any case, or null. Takes the registry's names
/// and the NIST/OpenSSL aliases for the two curves, since `-groups P-256` is
/// how most people have typed it before.
pub fn parseGroup(name: []const u8) ?Group {
    for (std.enums.values(Group)) |group| {
        if (std.ascii.eqlIgnoreCase(name, group.name())) return group;
    }
    const aliases = [_]struct { []const u8, Group }{
        .{ "P-256", .secp256r1 },
        .{ "prime256v1", .secp256r1 },
        .{ "P-384", .secp384r1 },
    };
    for (aliases) |alias| {
        if (std.ascii.eqlIgnoreCase(name, alias[0])) return alias[1];
    }
    return null;
}

/// The groups offered when `--tls-groups` is not given, in preference
/// order: the hybrid first, as Chrome, Firefox and OpenSSL 3.5 offer it,
/// then the classical three.
pub const groups_default = [_]Group{ .x25519_mlkem768, .x25519, .secp256r1, .secp384r1 };

/// Which of `groups` the first ClientHello carries a key share for: the
/// preferred one, and — when that one is post-quantum — the first classical
/// group after it too.
///
/// That second share is the browsers' trade, and it matters more here than
/// it does to them: a server without the hybrid answers on the classical
/// share in one round trip, where a hello sharing the hybrid alone would be
/// retried into a second — and a load generator that adds a round trip to
/// every handshake against most of today's servers is measuring itself.
pub fn keyShares(groups: []const Group, out: *[2]Group) []const Group {
    std.debug.assert(groups.len >= 1);
    out[0] = groups[0];
    if (!groups[0].postQuantum()) return out[0..1];
    for (groups[1..]) |group| {
        if (group.postQuantum()) continue;
        out[1] = group;
        return out[0..2];
    }
    return out[0..1];
}

/// What one handshake settled. No version: both engines speak TLS 1.3 and
/// nothing else, so the report states it rather than counting it.
pub const Session = struct {
    suite: CipherSuite,
    group: Group,
};

/// Completed handshakes, counted by what they negotiated.
///
/// A count per combination rather than the first one seen: connections
/// behind a load balancer do not have to agree, and a fleet that split
/// between two suites is exactly what a single "negotiated X" line would
/// hide. Fixed-size, so it merges and snapshots like the other counters.
pub const SessionTally = struct {
    counts: std.EnumArray(CipherSuite, std.EnumArray(Group, u64)) = .initFill(.initFill(0)),

    pub fn note(self: *SessionTally, session: Session) void {
        self.counts.getPtr(session.suite).getPtr(session.group).* += 1;
    }

    pub fn add(self: *SessionTally, other: SessionTally) void {
        for (std.enums.values(CipherSuite)) |suite| {
            for (std.enums.values(Group)) |group| {
                self.counts.getPtr(suite).getPtr(group).* += other.counts.get(suite).get(group);
            }
        }
    }

    pub fn total(self: *const SessionTally) u64 {
        var sum: u64 = 0;
        for (std.enums.values(CipherSuite)) |suite| {
            for (std.enums.values(Group)) |group| sum += self.counts.get(suite).get(group);
        }
        return sum;
    }

    pub const Entry = struct { session: Session, handshakes: u64 };
    pub const entries_max = std.enums.values(CipherSuite).len * std.enums.values(Group).len;

    /// The combinations that occurred, most frequent first, written into
    /// `out`. Ties keep enum order, so two runs that agree print alike.
    pub fn entries(self: *const SessionTally, out: *[entries_max]Entry) []Entry {
        var len: usize = 0;
        for (std.enums.values(CipherSuite)) |suite| {
            for (std.enums.values(Group)) |group| {
                const handshakes = self.counts.get(suite).get(group);
                if (handshakes == 0) continue;
                out[len] = .{ .session = .{ .suite = suite, .group = group }, .handshakes = handshakes };
                len += 1;
            }
        }
        std.sort.insertion(Entry, out[0..len], {}, struct {
            fn moreFrequent(_: void, a: Entry, b: Entry) bool {
                return a.handshakes > b.handshakes;
            }
        }.moreFrequent);
        return out[0..len];
    }
};

/// The private material zssl takes for each first-hello key share, and for
/// the group a HelloRetryRequest may name: sized for the widest group, which
/// is the hybrid's ML-KEM seed and X25519 scalar together.
const SharePrivate = @FieldType(zssl.ClientHandshake.Config, "key_share_private");
const RetryPrivate = @typeInfo(@FieldType(zssl.ClientHandshake.Config, "retry_key_share_private")).optional.child;

/// Random bytes one handshake draws: the client random, the private material
/// for both first-hello key shares, and the retry's. All of it every time,
/// though a classical lead leaves the second share unused and most handshakes
/// never retry: without the retry's, zssl refuses any HelloRetryRequest, and
/// a server that keys only on a group the hello did not share fails every
/// handshake it could have completed in one more round trip.
pub const entropy_bytes = 32 + @sizeOf(SharePrivate) + @sizeOf(RetryPrivate);

comptime {
    // `Options.key_share_storage` holds as many shares as zssl takes.
    std.debug.assert(zssl.ClientHandshake.key_shares_max == 2);
}

/// Whether `host` belongs in SNI. RFC 6066 §3 does not permit an IP literal
/// in HostName, and QUICHE (envoy's QUIC) closes a handshake that sends one
/// with QUIC_HANDSHAKE_FAILED_INVALID_HOSTNAME.
pub fn sendsServerName(host: []const u8) bool {
    if (host.len == 0) return false;
    _ = std.Io.net.IpAddress.parse(host, 0) catch return true;
    return false;
}

/// The zssl client configuration both engines start from: TCP's in
/// `State.handshake`, QUIC's in `h3conn`, which adds `.quic`. One function so
/// that a `--tls-*` flag, the trust decision and the entropy layout cannot
/// mean one thing over TCP and another over QUIC.
///
/// `trust.bundle == null` is `-k` (or no store): the certificate is then not
/// looked at at all, CertificateVerify included — see `State.handshake`.
/// Every slice is borrowed and must outlive the handshake.
pub fn clientConfig(
    entropy: *const [entropy_bytes]u8,
    host: []const u8,
    alpn: []const []const u8,
    trust: *Trust,
    options: *const Options,
    reassembly: []u8,
) zssl.ClientHandshake.Config {
    const verifying = trust.bundle != null;
    const share_end = 32 + @sizeOf(SharePrivate);
    return .{
        .client_random = entropy[0..32].*,
        .key_share_private = @bitCast(entropy[32..share_end].*),
        .retry_key_share_private = entropy[share_end..][0..@sizeOf(RetryPrivate)].*,
        .cipher_suites = options.cipher_suites,
        // `Group` is the wire code point, so the slices are zssl's `u16`s.
        .groups = @ptrCast(options.groups),
        .key_shares = @ptrCast(options.keyShareGroups()),
        // Sent under `-k` too: a server that needs it to pick a certificate
        // needs it either way, and withholding it would change which endpoint
        // is being measured.
        .server_name = if (sendsServerName(host)) host else null,
        .alpn_protocols = alpn,
        .certificate_policy = if (verifying) .leaf_signature else .insecure_no_verification,
        .chain_verifier = if (verifying) trust.verifier() else null,
        .reassembly = reassembly,
    };
}

/// What `client` settled, once its ServerHello was accepted.
pub fn sessionOf(client: *const zssl.ClientHandshake) ?Session {
    const settled = client.negotiated() orelse return null;
    // zssl negotiates only what it advertises, and `Group` names all of
    // that; a code point it does not name is a zssl that grew a group this
    // file was not taught, and filing it under another would lie.
    const group = std.enums.fromInt(Group, settled.group) orelse return null;
    return .{ .suite = settled.suite, .group = group };
}

/// A peer alert's name (RFC 8446 §6), or null for one zssl has no name for.
pub fn alertName(description: u8) ?[]const u8 {
    const named = std.enums.fromInt(zssl.alert.Description, description) orelse return null;
    return @tagName(named);
}

pub const HandshakeError = error{
    /// The chain did not build to a trusted anchor, the name did not match,
    /// or the leaf's own signature did not check out.
    CertificateVerificationFailed,
    /// The peer's bytes were not a TLS 1.3 handshake we could complete.
    TlsHandshakeFailed,
    /// The peer ended the handshake with a fatal alert; `peerAlert` says
    /// which. Kept apart from `TlsHandshakeFailed` because a narrowed
    /// `--tls-*` offer the server shares nothing with lands here, and the
    /// alert is the only place that says so.
    TlsHandshakeRefused,
    /// The socket failed, or the peer went away mid-handshake.
    TransportFailed,
    /// A record or flight larger than the buffers sized for it.
    HandshakeTooLarge,
};

/// Per-connection TLS state. Must not be moved once `handshake` has run: the
/// reader and writer interfaces hold pointers into this struct's own buffers.
///
/// Allocated as one undefined block per connection (`stats.Fleet`), so `init`
/// must run before anything reads a field, and `handshake` may be re-run to
/// reconnect — it tears the previous session down first.
pub const State = struct {
    /// Whether `client` holds a session that owes a `deinit`. The first thing
    /// written, because everything else starts as undefined memory.
    live: bool,

    client: zssl.ClientHandshake,
    records: zssl.record_buffer.RecordBuffer,
    trust: Trust,

    io: Io,
    stream: net.Stream,

    /// Decrypted application bytes handed out by `handleRecord` and not yet
    /// copied to the caller. Views `out_read`, so it dies at the next read.
    pending: []const u8,
    /// Set once the peer's close_notify or a transport EOF landed.
    read_closed: bool,

    reader_impl: Reader,
    writer_impl: Writer,

    record_storage: [zssl.record.wire_record_bytes_max]u8,
    reassembly: [reassembly_bytes]u8,
    /// Two out buffers, not one. `handleRecord` decrypts *into* this buffer
    /// and returns a slice of it, so a write that sealed a record through the
    /// same buffer would overwrite plaintext a concurrent read still owed the
    /// caller. HTTP/1.1 alternates and would never notice; h2 interleaves and
    /// would, silently and rarely, which is the worst way to find it.
    out_read: [out_bytes]u8,
    out_write: [out_bytes]u8,
    read_storage: [read_buffer_bytes]u8,
    write_storage: [write_buffer_bytes]u8,

    /// Bring a freshly allocated block to a state where every other method is
    /// safe to call. Nothing else may read a field first.
    pub fn init(self: *State) void {
        self.live = false;
    }

    pub fn deinit(self: *State) void {
        if (!self.live) return;
        self.client.deinit();
        self.live = false;
    }

    /// Perform the TLS handshake over `stream`, offering `alpn`.
    ///
    /// When `insecure` is true (`-k`) the certificate is not looked at *at
    /// all*: not the hostname, not the chain, and not the CertificateVerify
    /// that would prove the peer holds the key its leaf names. The session is
    /// encrypted and wholly unauthenticated.
    ///
    /// That is more permissive than curl's `-k`, which still checks
    /// possession, and it is the deliberate choice for a benchmarking tool:
    /// `-k` means "measure this endpoint whatever it presents", including
    /// leaf key types zssl would otherwise refuse. It is not a weaker version
    /// of verification, it is the absence of it.
    pub fn handshake(
        self: *State,
        io: Io,
        gpa: std.mem.Allocator,
        stream: net.Stream,
        host: []const u8,
        insecure: bool,
        ca: ?*CaStore,
        alpn: []const []const u8,
        options: *const Options,
    ) HandshakeError!void {
        _ = gpa;
        // Reconnects land here on a state that still owns the last session.
        self.deinit();

        self.io = io;
        self.stream = stream;
        self.pending = &.{};
        self.read_closed = false;
        self.records = .init(&self.record_storage);
        self.reader_impl = .init(self);
        self.writer_impl = .init(self);

        // `-k`, or a run with no trust store to check against, verifies
        // neither name nor chain. Everything else gets both.
        const verifying = !insecure and ca != null;
        self.trust = .{
            .io = io,
            .bundle = if (verifying) &ca.?.bundle else null,
            .host = host,
        };

        var entropy: [entropy_bytes]u8 = undefined;
        io.random(&entropy);
        // zssl copies the scalars into its own `Config` and wipes those at
        // `deinit`; this copy is the one it cannot reach.
        defer std.crypto.secureZero(u8, &entropy);
        self.client = .init(&clientConfig(&entropy, host, alpn, &self.trust, options, &self.reassembly));
        self.live = true;

        try self.transportWrite(self.client.start(&self.out_read));
        while (self.client.state != .connected) {
            const wire_record = self.nextRecord() catch |err| return switch (err) {
                error.RecordFailed => error.HandshakeTooLarge,
                error.PeerClosed, error.TransportFailed => error.TransportFailed,
            };
            // One record can carry more than one message, so the first event
            // comes from the record and the rest from `drain` until it
            // answers null. Null is "nothing further", never "the last
            // message resolved to nothing" â zssl skips those itself.
            var event = self.client.handleRecord(wire_record, &self.out_read) catch |err|
                return self.trust.classify(err);
            while (event) |ready| : (event = self.client.drain(&self.out_read) catch |err|
                return self.trust.classify(err))
            {
                switch (ready) {
                    .ticket => {},
                    .send => |bytes| try self.transportWrite(bytes),
                    .connected => |flight| try self.transportWrite(flight),
                    // Neither can arrive before `connected`; zssl answers
                    // `UnexpectedMessage` for the first and we offer no early
                    // data, so this is a zssl bug rather than a peer's.
                    .application_data => unreachable,
                    .closed => return error.TransportFailed,
                }
            }
        }
    }

    /// The protocol ALPN settled on, or null if the peer selected none.
    ///
    /// Checked by the caller rather than asserted here: a server that ignores
    /// the offer and answers HTTP/1.1 to an `h2` request is a real thing to
    /// meet, and a load generator should report it rather than crash on it.
    pub fn negotiatedAlpn(self: *State) ?[]const u8 {
        return self.client.alpnSelected();
    }

    /// What the last handshake settled, once its ServerHello was accepted.
    pub fn negotiated(self: *State) ?Session {
        if (!self.live) return null;
        return sessionOf(&self.client);
    }

    /// The fatal alert the peer ended the last handshake with, if it sent
    /// one: the wire byte, for `alertName`.
    pub fn peerAlert(self: *State) ?u8 {
        if (!self.live) return null;
        return self.client.peer_alert_description;
    }

    pub fn reader(self: *State) *Io.Reader {
        return &self.reader_impl.interface;
    }

    pub fn writer(self: *State) *Io.Writer {
        return &self.writer_impl.interface;
    }

    // ── transport ────────────────────────────────────────────────────────

    /// Why a record could not be produced. The three are kept apart because
    /// the read path has to tell a *close* from a *failure*: collapsing them
    /// reports a connection reset mid-body as a clean end of stream, and a
    /// close-delimited HTTP response truncated by a reset then parses as a
    /// complete one and is counted as a success.
    const RecordError = error{
        /// The peer stopped sending. A transport EOF, not a `close_notify`;
        /// TLS calls that truncation, but enough servers close this way that
        /// the caller is left to judge whether it landed at a legal point.
        PeerClosed,
        /// The socket failed, or the run's watchdog shut it down.
        TransportFailed,
        /// The bytes were not a record we could frame.
        RecordFailed,
    };

    /// Read straight into the record buffer's own writable region, so a
    /// record is staged once rather than copied through a second buffer.
    fn fillRecords(self: *State) RecordError!void {
        const room = self.records.writable();
        var data: [1][]u8 = .{room};
        const n = self.stream.read(self.io, &data) catch return error.TransportFailed;
        if (n == 0) return error.PeerClosed;
        self.records.advance(n);
    }

    /// The next whole record off the wire.
    fn nextRecord(self: *State) RecordError![]const u8 {
        while (true) {
            if (self.records.next() catch return error.RecordFailed) |wire_record| {
                return wire_record;
            }
            try self.fillRecords();
        }
    }

    fn transportWrite(self: *State, bytes: []const u8) HandshakeError!void {
        var rest = bytes;
        while (rest.len != 0) {
            const data: [1][]const u8 = .{rest};
            const result = self.io.operate(.{ .net_write = .{
                .socket_handle = self.stream.socket.handle,
                .data = &data,
            } }) catch return error.TransportFailed;
            const n = result.net_write catch return error.TransportFailed;
            rest = rest[n..];
        }
    }

    // ── application data ─────────────────────────────────────────────────

    const StreamError = error{ EndOfStream, Failed };

    /// Drive the record loop until it yields application bytes, or the
    /// session ends. The result views `out_read` and dies at the next call.
    fn nextApplicationData(self: *State) StreamError![]const u8 {
        if (self.read_closed) return error.EndOfStream;
        while (true) {
            const wire_record = self.nextRecord() catch |err| {
                self.read_closed = true;
                return switch (err) {
                    // How most servers end a close-delimited response.
                    error.PeerClosed => error.EndOfStream,
                    // A reset, or the wire timeout shutting the socket down.
                    // Reported as a failure so a body cut short is counted as
                    // one instead of parsing as a complete response.
                    error.TransportFailed, error.RecordFailed => error.Failed,
                };
            };
            var event = self.client.handleRecord(wire_record, &self.out_read) catch {
                self.read_closed = true;
                return error.Failed;
            };
            // A record's inner content type is singular, so the drain only
            // ever has more to say about a handshake record: a ticket packed
            // with a KeyUpdate is what Go and OpenSSL emit, and reading just
            // the first would strand the second until the next record.
            // Returning below therefore leaves nothing behind â the record
            // that carried application data carried only that.
            while (event) |ready| : (event = self.client.drain(&self.out_read) catch {
                self.read_closed = true;
                return error.Failed;
            }) {
                switch (ready) {
                    // A zero-length record is legal and carries nothing; keep
                    // reading rather than reporting a false end of stream.
                    .application_data => |plaintext| if (plaintext.len != 0) return plaintext,
                    // Post-handshake traffic: a KeyUpdate we must answer, or a
                    // ticket we have no use for.
                    .send => |bytes| self.transportWrite(bytes) catch {
                        self.read_closed = true;
                        return error.Failed;
                    },
                    .ticket => {},
                    .closed => {
                        self.read_closed = true;
                        return error.EndOfStream;
                    },
                    .connected => unreachable, // Already connected.
                }
            }
        }
    }

    /// Seal `bytes` into records and put them on the wire. TLS caps a record's
    /// plaintext at 16 KiB (§5.1), so anything longer becomes several.
    fn sendApplicationData(self: *State, bytes: []const u8) Io.Writer.Error!void {
        // zssl asserts the session is connected, so writing after the peer
        // closed would panic the process rather than fail the connection.
        // `connection.zig` does not do that today — it drops the connection
        // on any read failure — but that is a property of a caller in another
        // file, and one missed reconnect should not take the fleet down.
        if (self.read_closed or self.client.state != .connected) return error.WriteFailed;
        var rest = bytes;
        while (rest.len != 0) {
            const take = @min(rest.len, zssl.record.plaintext_bytes_max);
            const sealed = self.client.sendApplicationData(rest[0..take], &self.out_write) catch
                return error.WriteFailed;
            self.transportWrite(sealed) catch return error.WriteFailed;
            rest = rest[take..];
        }
    }

    pub const Reader = struct {
        interface: Io.Reader,

        fn init(self: *State) Reader {
            return .{ .interface = .{
                .vtable = &.{ .stream = streamImpl },
                .buffer = &self.read_storage,
                .seek = 0,
                .end = 0,
            } };
        }

        /// Copy decrypted application data into `io_w`.
        ///
        /// This honours the `Io.Reader.stream` contract rather than repointing
        /// `io_r.buffer` at the plaintext in place. Repointing removes a copy
        /// but makes the reader's capacity equal to the current record's
        /// length, which breaks every stdlib path that buffers across records
        /// — `peek`, `takeDelimiterInclusive` and friends, which is precisely
        /// what zurl's response parser is built from.
        fn streamImpl(
            io_r: *Io.Reader,
            io_w: *Io.Writer,
            limit: Io.Limit,
        ) Io.Reader.StreamError!usize {
            const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r));
            const self: *State = @alignCast(@fieldParentPtr("reader_impl", r));

            if (self.pending.len == 0) {
                self.pending = self.nextApplicationData() catch |err| switch (err) {
                    error.EndOfStream => return error.EndOfStream,
                    error.Failed => return error.ReadFailed,
                };
            }
            // A short write leaves the remainder pending for the next call,
            // and an error leaves it whole: `pending` only advances by what
            // the destination accepted.
            const n = try io_w.write(limit.sliceConst(self.pending));
            self.pending = self.pending[n..];
            return n;
        }
    };

    pub const Writer = struct {
        interface: Io.Writer,

        fn init(self: *State) Writer {
            return .{ .interface = .{
                .vtable = &.{ .drain = drainImpl },
                .buffer = &self.write_storage,
            } };
        }

        fn drainImpl(
            io_w: *Io.Writer,
            data: []const []const u8,
            splat: usize,
        ) Io.Writer.Error!usize {
            const w: *Writer = @alignCast(@fieldParentPtr("interface", io_w));
            const self: *State = @alignCast(@fieldParentPtr("writer_impl", w));

            // Buffered plaintext first, then each slice, with the last
            // repeated `splat` times; `consume` subtracts the buffered part.
            var total: usize = 0;
            const buffered = io_w.buffered();
            if (buffered.len != 0) {
                try self.sendApplicationData(buffered);
                total += buffered.len;
            }
            if (data.len != 0) {
                for (data[0 .. data.len - 1]) |slice| {
                    try self.sendApplicationData(slice);
                    total += slice.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| {
                    try self.sendApplicationData(last);
                    total += last.len;
                }
            }
            return io_w.consume(total);
        }
    };
};

/// zrk's half of the trust decision: the chain building and RFC 9525 name
/// matching zssl leaves to its embedder.
///
/// Reached through `ClientHandshake.Config.chain_verifier`, which shows the
/// peer's chain while its bytes are still live and takes a yes or no. The
/// reason for the failure is kept here because the callback can only answer
/// with a bool, and "which certificate error" is worth reporting.
///
/// Public because both transports reach it: the TCP session below, and
/// `h3conn`'s, which runs the same zssl client in QUIC mode.
pub const Trust = struct {
    io: Io,
    /// null when this connection verifies nothing (`-k`, or no trust store).
    bundle: ?*const Certificate.Bundle,
    host: []const u8,
    failed: bool = false,

    pub fn verifier(self: *Trust) zssl.ClientHandshake.ChainVerifier {
        return .{ .context = self, .verify = Trust.verify };
    }

    pub fn verify(context: *anyopaque, chain: zssl.certificate_list.CertificateList) bool {
        const self: *Trust = @ptrCast(@alignCast(context));
        const bundle = self.bundle orelse return true;
        verifyChain(bundle, chain, self.host, self.io) catch {
            self.failed = true;
            return false;
        };
        return true;
    }

    /// Turn a zssl handshake error into this file's vocabulary, using what
    /// the verifier recorded to tell "we refused the chain" apart from "the
    /// leaf's own signature did not check out" — zssl reports both as
    /// `BadCertificate`, and only the first is a trust decision zrk made.
    pub fn classify(self: *const Trust, err: anyerror) HandshakeError {
        if (self.failed) return error.CertificateVerificationFailed;
        return switch (err) {
            error.BadCertificate, error.BadSignature => error.CertificateVerificationFailed,
            error.BufferOverflow => error.HandshakeTooLarge,
            error.PeerAlert => error.TlsHandshakeRefused,
            else => error.TlsHandshakeFailed,
        };
    }
};

/// What a certificate is permitted to do as an issuer (RFC 5280 §4.2.1.9,
/// §4.2.1.3), read back out of its DER.
///
/// `std.crypto.Certificate` parses these extensions' OIDs but keeps only the
/// subject alternative name, and `Parsed.verify` checks issuer name, validity
/// and signature and nothing else — so a chain walk built on it alone will
/// happily let an end-entity certificate sign another certificate. That is
/// the hole this closes.
const IssuerCapability = struct {
    is_ca: bool,
    /// `pathLenConstraint`: how many non-self-issued intermediates may sit
    /// between this certificate and the leaf. Null means unconstrained.
    path_len: ?u8,
    /// keyUsage is optional; absent means unconstrained (§4.2.1.3), present
    /// means `keyCertSign` has to be among the bits.
    permits_cert_sign: bool,
};

/// Re-walk `tbsCertificate` to the extensions block and read basicConstraints
/// and keyUsage.
///
/// The walk is duplicated from `std.crypto.Certificate.parse` because `Parsed`
/// does not retain the offset the extensions start at — it keeps slices, not
/// the `subjectPublicKeyInfo` element that locates what follows it.
fn issuerCapability(parsed: Certificate.Parsed) !IssuerCapability {
    // A v1 or v2 certificate carries no extensions at all, so it asserts no
    // cA bit and cannot be an issuer under this policy.
    if (parsed.version == .v1) return .{ .is_ca = false, .path_len = null, .permits_cert_sign = false };

    const der = Certificate.der;
    const bytes = parsed.certificate.buffer;
    const certificate = try der.Element.parse(bytes, parsed.certificate.index);
    const tbs = try der.Element.parse(bytes, certificate.slice.start);
    const version_elem = try der.Element.parse(bytes, tbs.slice.start);
    // `[0] EXPLICIT version` is optional; when absent the first element is
    // already the serial number.
    const serial = if (@as(u8, @bitCast(version_elem.identifier)) == 0xa0)
        try der.Element.parse(bytes, version_elem.slice.end)
    else
        version_elem;
    const tbs_signature = try der.Element.parse(bytes, serial.slice.end);
    const issuer = try der.Element.parse(bytes, tbs_signature.slice.end);
    const validity = try der.Element.parse(bytes, issuer.slice.end);
    const subject = try der.Element.parse(bytes, validity.slice.end);
    const pub_key_info = try der.Element.parse(bytes, subject.slice.end);

    var capability: IssuerCapability = .{
        .is_ca = false,
        .path_len = null,
        // Absent keyUsage is unconstrained, so this starts true and is
        // narrowed only if the extension actually appears.
        .permits_cert_sign = true,
    };
    if (pub_key_info.slice.end >= tbs.slice.end) return capability;

    // `[3] EXPLICIT extensions`. std matches the context tag number against
    // `.bitstring` because both are 3; the same trick is used here so the two
    // walks cannot disagree about where extensions begin.
    const outer = try der.Element.parse(bytes, pub_key_info.slice.end);
    if (outer.identifier.tag != .bitstring) return capability;
    const extensions = try der.Element.parse(bytes, outer.slice.start);

    var index = extensions.slice.start;
    while (index < extensions.slice.end) {
        const extension = try der.Element.parse(bytes, index);
        index = extension.slice.end;
        const oid = try der.Element.parse(bytes, extension.slice.start);
        // The optional `critical` BOOLEAN sits between the OID and the value.
        const after_oid = try der.Element.parse(bytes, oid.slice.end);
        const value = if (after_oid.identifier.tag != .boolean)
            after_oid
        else
            try der.Element.parse(bytes, after_oid.slice.end);
        const oid_bytes = bytes[oid.slice.start..oid.slice.end];
        if (std.mem.eql(u8, oid_bytes, &.{ 0x55, 0x1d, 0x13 })) {
            try readBasicConstraints(bytes, value, &capability);
        } else if (std.mem.eql(u8, oid_bytes, &.{ 0x55, 0x1d, 0x0f })) {
            capability.permits_cert_sign = try readKeyCertSign(bytes, value);
        }
    }
    return capability;
}

/// `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
/// pathLenConstraint INTEGER (0..MAX) OPTIONAL }`, inside the extension's
/// OCTET STRING.
fn readBasicConstraints(
    bytes: []const u8,
    value: Certificate.der.Element,
    capability: *IssuerCapability,
) !void {
    const der = Certificate.der;
    const sequence = try der.Element.parse(bytes, value.slice.start);
    if (sequence.identifier.tag != .sequence) return error.CertificateFieldHasWrongDataType;
    var index = sequence.slice.start;
    if (index >= sequence.slice.end) return; // Both members defaulted/absent.
    const first = try der.Element.parse(bytes, index);
    var rest = first;
    if (first.identifier.tag == .boolean) {
        if (first.slice.end - first.slice.start != 1) return error.CertificateFieldHasInvalidLength;
        // DER says TRUE is 0xff, but be liberal in what a nonzero byte means
        // here: anything other than zero asserts the bit.
        capability.is_ca = bytes[first.slice.start] != 0;
        index = first.slice.end;
        if (index >= sequence.slice.end) return;
        rest = try der.Element.parse(bytes, index);
    }
    if (rest.identifier.tag == .integer) {
        const length = rest.slice.end - rest.slice.start;
        // A path length that does not fit in a byte is longer than any chain
        // we would walk, so it constrains nothing.
        if (length == 1) capability.path_len = bytes[rest.slice.start];
    }
}

/// `KeyUsage ::= BIT STRING`, where `keyCertSign` is bit 5 counting from the
/// most significant bit of the first data byte.
fn readKeyCertSign(bytes: []const u8, value: Certificate.der.Element) !bool {
    const der = Certificate.der;
    const bit_string = try der.Element.parse(bytes, value.slice.start);
    if (bit_string.identifier.tag != .bitstring) return error.CertificateFieldHasWrongDataType;
    // The first content byte counts unused trailing bits; the flags follow.
    if (bit_string.slice.end - bit_string.slice.start < 2) return false;
    const flags = bytes[bit_string.slice.start + 1];
    return flags & 0x04 != 0;
}

const VerifyError = error{
    CertificateHostMismatch,
    CertificateIssuerNotFound,
    CertificateMalformed,
    CertificateNotTrusted,
    /// A certificate in the chain signed the one before it without being
    /// allowed to sign anything: no `cA` bit, no `keyCertSign`, or a
    /// `pathLenConstraint` shorter than the chain that followed it.
    CertificateIssuerNotCa,
};

/// Walk the peer's chain from leaf to anchor, the way `std.crypto.tls.Client`
/// does internally: the leaf's name must match the host, each certificate must
/// be signed by the next, and some certificate along the way must be signed by
/// something in the system bundle.
fn verifyChain(
    bundle: *const Certificate.Bundle,
    chain: zssl.certificate_list.CertificateList,
    host: []const u8,
    io: Io,
) VerifyError!void {
    const now_sec = Io.Timestamp.now(io, .real).toSeconds();
    var it = chain.iterator();
    var index: usize = 0;
    var previous: Certificate.Parsed = undefined;
    while (it.next() catch return error.CertificateMalformed) |der| : (index += 1) {
        const certificate: Certificate = .{ .buffer = der, .index = 0 };
        const subject = certificate.parse() catch return error.CertificateMalformed;
        if (index == 0) {
            // RFC 9525: the name is checked on the leaf and nowhere else.
            subject.verifyHostName(host) catch return error.CertificateHostMismatch;
        } else {
            // Each certificate must actually have issued the one before it,
            // so a peer cannot smuggle an unrelated trusted certificate into
            // the list to satisfy the anchor check below.
            previous.verify(subject, now_sec) catch return error.CertificateNotTrusted;
            // And it must have been *allowed* to issue it. Without this, any
            // holder of a publicly-trusted end-entity certificate can sign a
            // certificate for any name and present
            // [forged, their_leaf, real_intermediate]: every signature checks
            // out and the walk reaches a real anchor. `Parsed.verify` does not
            // look at basicConstraints, so the check has to be here.
            const capability = issuerCapability(subject) catch return error.CertificateMalformed;
            if (!capability.is_ca) return error.CertificateIssuerNotCa;
            if (!capability.permits_cert_sign) return error.CertificateIssuerNotCa;
            // `pathLenConstraint` counts the intermediates allowed between
            // this certificate and the leaf, which is how many the peer put
            // there: everything at a lower index except the leaf itself.
            if (capability.path_len) |limit| {
                if (index - 1 > limit) return error.CertificateIssuerNotCa;
            }
        }
        if (bundle.verify(subject, now_sec)) {
            return;
        } else |err| switch (err) {
            // Not an anchor: keep walking outward.
            error.CertificateIssuerNotFound => {},
            else => return error.CertificateNotTrusted,
        }
        previous = subject;
    }
    // Every certificate the peer sent, and none of them reached an anchor.
    return error.CertificateIssuerNotFound;
}

/// A self-signed P-256 leaf for `zrk.test`, valid until 2126, generated by
/// openssl and committed as DER so the tests need neither a network nor an
/// openssl on PATH. Throwaway material, never a credential.
const test_leaf_der = @embedFile("testdata/leaf.der");

/// A second self-signed leaf, unrelated to the first — a different key and a
/// different name — for the case where a chain's links do not actually sign
/// each other.
const test_unrelated_der = @embedFile("testdata/unrelated.der");

/// Frame one DER certificate as a §4.4.2 `certificate_list` — a u24 length
/// and an empty extensions block per entry — so a test can hand `verifyChain`
/// what the handshake would.
fn testChain(storage: []u8, certificates: []const []const u8) zssl.certificate_list.CertificateList {
    var index: usize = 0;
    for (certificates) |der| {
        std.mem.writeInt(u24, storage[index..][0..3], @intCast(der.len), .big);
        index += 3;
        @memcpy(storage[index..][0..der.len], der);
        index += der.len;
        std.mem.writeInt(u16, storage[index..][0..2], 0, .big);
        index += 2;
    }
    return .init(storage[0..index]);
}

/// A CA (`CA:TRUE`, `keyCertSign`) and a leaf it actually issued.
const test_ca_der = @embedFile("testdata/ca.der");
const test_ca_issued_leaf_der = @embedFile("testdata/ca-issued-leaf.der");

/// The impersonation chain: an ordinary end-entity certificate
/// (`CA:FALSE`) and a leaf for someone else's name that it signed.
const test_attacker_leaf_der = @embedFile("testdata/attacker-leaf.der");
const test_forged_leaf_der = @embedFile("testdata/forged-leaf.der");

test "verifyChain refuses an end-entity certificate acting as a CA" {
    // The attack this exists to stop: an adversary holding any leaf a real
    // CA issued signs a certificate for someone else's name and presents
    // [forged, their_leaf, real_intermediate, ...]. Every signature checks
    // out and the walk reaches a genuine anchor, so name matching and
    // link-signing alone accept it. `basicConstraints` is what does not.
    var storage: [4096]u8 = undefined;
    const chain = testChain(&storage, &.{ test_forged_leaf_der, test_attacker_leaf_der });
    const empty: Certificate.Bundle = .empty;
    try std.testing.expectError(
        error.CertificateIssuerNotCa,
        verifyChain(&empty, chain, "victim.zrk.test", std.testing.io),
    );
}

test "verifyChain accepts a real CA as an issuer" {
    // The other half of the pair: an issuer that does assert cA and
    // keyCertSign passes the capability check and the walk continues,
    // failing only because this bundle trusts nothing. Without this the
    // test above would pass just as well against a check that refused
    // every issuer.
    var storage: [4096]u8 = undefined;
    const chain = testChain(&storage, &.{ test_ca_issued_leaf_der, test_ca_der });
    const empty: Certificate.Bundle = .empty;
    try std.testing.expectError(
        error.CertificateIssuerNotFound,
        verifyChain(&empty, chain, "good.zrk.test", std.testing.io),
    );
}

test "verifyChain checks the name on the leaf, before the anchor" {
    var storage: [1024]u8 = undefined;
    const chain = testChain(&storage, &.{test_leaf_der});
    // An empty bundle trusts nothing, so a name that *matches* can only fail
    // by running out of chain — which is what separates the two branches.
    const empty: Certificate.Bundle = .empty;
    const io = std.testing.io;

    try std.testing.expectError(
        error.CertificateHostMismatch,
        verifyChain(&empty, chain, "not-zrk.test", io),
    );
    try std.testing.expectError(
        error.CertificateIssuerNotFound,
        verifyChain(&empty, chain, "zrk.test", io),
    );
    // The SAN carries two names and both must be honoured; a check that only
    // read the subject CN would pass the first and fail this.
    try std.testing.expectError(
        error.CertificateIssuerNotFound,
        verifyChain(&empty, chain, "www.zrk.test", io),
    );
}

test "verifyChain refuses a chain whose links do not sign each other" {
    // An unrelated certificate appended after the leaf. It did not issue the
    // leaf, so the link check must reject it rather than walking on to look
    // for an anchor — without that check a peer could append any certificate
    // it liked in order to reach one the bundle happens to trust.
    //
    // Not the leaf twice: a self-signed certificate *is* validly signed by
    // itself, so that pair is a legitimate link and proves nothing.
    var storage: [1024]u8 = undefined;
    const chain = testChain(&storage, &.{ test_leaf_der, test_unrelated_der });
    const empty: Certificate.Bundle = .empty;
    try std.testing.expectError(
        error.CertificateNotTrusted,
        verifyChain(&empty, chain, "zrk.test", std.testing.io),
    );
}

test "verifyChain rejects a malformed chain rather than trusting it" {
    // A length that overruns the buffer: the iterator errors, and the
    // failure must be a refusal, not a fall-through to "no issuer found".
    var storage: [16]u8 = .{ 0, 0xff, 0xff, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const chain = zssl.certificate_list.CertificateList.init(storage[0..6]);
    const empty: Certificate.Bundle = .empty;
    try std.testing.expectError(
        error.CertificateMalformed,
        verifyChain(&empty, chain, "zrk.test", std.testing.io),
    );
}

/// What to offer for each protocol, in preference order.
///
/// `http/1.1` is offered alongside `h2` so that a server without HTTP/2 answers
/// on the protocol it does have instead of failing the handshake — the caller
/// then sees the mismatch through `negotiatedAlpn` and can report it.
pub const alpn_http1: []const []const u8 = &.{"http/1.1"};
pub const alpn_http2: []const []const u8 = &.{ "h2", "http/1.1" };

test "parseSuite takes the IANA names in any case, and nothing else" {
    for (std.enums.values(CipherSuite)) |suite| {
        try std.testing.expectEqual(suite, parseSuite(suiteName(suite)).?);
    }
    try std.testing.expectEqual(CipherSuite.aes_256_gcm_sha384, parseSuite("tls_aes_256_gcm_sha384").?);
    // OpenSSL's TLS 1.2 spellings name no TLS 1.3 suite.
    try std.testing.expectEqual(@as(?CipherSuite, null), parseSuite("ECDHE-RSA-AES128-GCM-SHA256"));
    try std.testing.expectEqual(@as(?CipherSuite, null), parseSuite("TLS_AES_128_GCM"));
    try std.testing.expectEqual(@as(?CipherSuite, null), parseSuite(""));
}

test "SessionTally merges per combination and lists the most frequent first" {
    var left: SessionTally = .{};
    var right: SessionTally = .{};
    left.note(.{ .suite = .aes_128_gcm_sha256, .group = .x25519 });
    right.note(.{ .suite = .aes_256_gcm_sha384, .group = .secp384r1 });
    right.note(.{ .suite = .aes_256_gcm_sha384, .group = .secp384r1 });
    left.add(right);
    try std.testing.expectEqual(@as(u64, 3), left.total());

    var storage: [SessionTally.entries_max]SessionTally.Entry = undefined;
    const listed = left.entries(&storage);
    try std.testing.expectEqual(@as(usize, 2), listed.len);
    try std.testing.expectEqual(CipherSuite.aes_256_gcm_sha384, listed[0].session.suite);
    try std.testing.expectEqual(Group.secp384r1, listed[0].session.group);
    try std.testing.expectEqual(@as(u64, 2), listed[0].handshakes);
    try std.testing.expectEqual(CipherSuite.aes_128_gcm_sha256, listed[1].session.suite);

    const empty: SessionTally = .{};
    try std.testing.expectEqual(@as(usize, 0), empty.entries(&storage).len);
}

test "alertName names the alerts zssl knows and declines the rest" {
    try std.testing.expectEqualStrings("handshake_failure", alertName(40).?);
    try std.testing.expectEqualStrings("protocol_version", alertName(70).?);
    try std.testing.expectEqual(@as(?[]const u8, null), alertName(255));
}

test "parseGroup takes the registry names and the curves' common aliases" {
    for (std.enums.values(Group)) |group| {
        try std.testing.expectEqual(group, parseGroup(group.name()).?);
    }
    try std.testing.expectEqual(Group.x25519_mlkem768, parseGroup("x25519mlkem768").?);
    try std.testing.expectEqual(Group.secp256r1, parseGroup("P-256").?);
    try std.testing.expectEqual(Group.secp256r1, parseGroup("prime256v1").?);
    try std.testing.expectEqual(Group.secp384r1, parseGroup("p-384").?);
    // Registered, and not something zssl can key.
    try std.testing.expectEqual(@as(?Group, null), parseGroup("x448"));
    try std.testing.expectEqual(@as(?Group, null), parseGroup("SecP256r1MLKEM768"));
}

test "keyShares: the preferred group, and a classical fallback behind a post-quantum one" {
    var out: [2]Group = undefined;
    // The default: the hybrid and X25519, so a server without the hybrid
    // answers in one round trip.
    try std.testing.expectEqualSlices(Group, &.{ .x25519_mlkem768, .x25519 }, keyShares(&groups_default, &out));
    // The fallback is the first classical group named, whichever it is.
    try std.testing.expectEqualSlices(Group, &.{ .x25519_mlkem768, .secp256r1 }, keyShares(&.{ .x25519_mlkem768, .secp256r1, .x25519 }, &out));
    // Classical first: one share, and the hybrid is what a retry reaches.
    try std.testing.expectEqualSlices(Group, &.{.x25519}, keyShares(&.{ .x25519, .x25519_mlkem768 }, &out));
    // The hybrid alone is the hybrid alone: asked for, so no fallback.
    try std.testing.expectEqualSlices(Group, &.{.x25519_mlkem768}, keyShares(&.{.x25519_mlkem768}, &out));
}

test "Options' defaults are what init derives, so zssl's subset assert holds either way" {
    const defaults: Options = .{};
    const derived: Options = .init(defaults.cipher_suites, defaults.groups);
    try std.testing.expectEqualSlices(Group, derived.keyShareGroups(), defaults.keyShareGroups());
    // A narrowed list re-derives its shares rather than keeping the default's.
    const classical: Options = .init(defaults.cipher_suites, &.{ .secp384r1, .x25519 });
    try std.testing.expectEqualSlices(Group, &.{.secp384r1}, classical.keyShareGroups());
}

test "clientConfig hands zssl the groups and shares as wire code points" {
    var entropy: [entropy_bytes]u8 = @splat(0x5a);
    var trust: Trust = .{ .io = std.testing.io, .bundle = null, .host = "zrk.test" };
    var reassembly: [reassembly_bytes]u8 = undefined;
    const options: Options = .init(&.{.aes_256_gcm_sha384}, &.{ .x25519_mlkem768, .secp256r1 });
    const config = clientConfig(&entropy, "zrk.test", &.{"h2"}, &trust, &options, &reassembly);
    try std.testing.expectEqualSlices(u16, &.{ 0x11ec, 0x0017 }, config.groups);
    try std.testing.expectEqualSlices(u16, &.{ 0x11ec, 0x0017 }, config.key_shares);
    try std.testing.expectEqualSlices(CipherSuite, &.{.aes_256_gcm_sha384}, config.cipher_suites);
    // `-k`: nothing checked, CertificateVerify included.
    try std.testing.expectEqual(zssl.ClientHandshake.CertificatePolicy.insecure_no_verification, config.certificate_policy);
    // An IP literal goes without SNI; a name goes with it.
    try std.testing.expectEqual(@as(?[]const u8, null), clientConfig(&entropy, "127.0.0.1", &.{"h2"}, &trust, &options, &reassembly).server_name);
    try std.testing.expectEqualStrings("zrk.test", config.server_name.?);
}
