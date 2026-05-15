const std = @import("std");
const compiler = @import("compiler.zig");
const common = @import("common.zig");
const ast = @import("ast.zig");

/// Capture information for a matched group
pub const Capture = struct {
    start: usize,
    end: usize,
    text: []const u8,
};

/// Result of a successful match.
///
/// NOTE: `captures` aliases a buffer owned by the `VM` and is only valid until
/// the next `matchAt` call on that VM. Consumers must copy what they need
/// before re-driving the VM. `deinit` is intentionally a no-op kept for
/// source compatibility with existing call sites (the VM owns the memory).
pub const MatchResult = struct {
    start: usize,
    end: usize,
    captures: []Capture,

    pub fn deinit(self: *MatchResult, allocator: std.mem.Allocator) void {
        _ = self;
        _ = allocator;
    }
};

/// A live NFA simulation path. After the Pike-VM rebuild a thread is just its
/// NFA state id — its capture slots live in the VM's flat `slots` pool, indexed
/// by (half, position-in-list), so there is no per-thread heap allocation.
const Thread = struct {
    state: compiler.StateId,
};

/// Sentinel for "capture slot not set" (replaces `?usize` to avoid optional
/// overhead in the hottest array).
const NO_SLOT: usize = std.math.maxInt(usize);

/// Sparse set over NFA state ids (Russ Cox / research.swtch.com/sparse).
/// O(1) add/contains/clear with no per-step memset — it deliberately relies on
/// the `dense[idx] == s` guard so the backing arrays never need initialization.
const SparseSet = struct {
    dense: []u32,
    sparse: []u32,
    len: usize = 0,

    fn init(allocator: std.mem.Allocator, n: usize) !SparseSet {
        return .{
            .dense = try allocator.alloc(u32, @max(1, n)),
            .sparse = try allocator.alloc(u32, @max(1, n)),
            .len = 0,
        };
    }

    fn deinit(self: *SparseSet, allocator: std.mem.Allocator) void {
        allocator.free(self.dense);
        allocator.free(self.sparse);
    }

    inline fn clear(self: *SparseSet) void {
        self.len = 0;
    }

    inline fn contains(self: *const SparseSet, s: usize) bool {
        const i = self.sparse[s];
        return i < self.len and self.dense[i] == @as(u32, @intCast(s));
    }

    /// Caller must ensure `!contains(s)`.
    inline fn add(self: *SparseSet, s: usize) void {
        self.dense[self.len] = @intCast(s);
        self.sparse[s] = @intCast(self.len);
        self.len += 1;
    }
};

/// Virtual Machine for executing the Thompson NFA.
///
/// Scratch buffers (thread lists, capture-slot pool, sparse set, capture
/// output) are allocated once via `initBuffers` and reused across every
/// `matchAt` call for the lifetime of the VM. A VM is created per top-level
/// `Regex` call (stack-local) — it is NOT shared across threads.
pub const VM = struct {
    nfa: *compiler.NFA,
    allocator: std.mem.Allocator,
    num_captures: usize,
    flags: common.CompileFlags,

    // Reusable scratch (owned; allocated in initBuffers, freed in deinit).
    num_states: usize = 0,
    region_size: usize = 0, // = 2 * num_captures
    slots: []usize = &.{},
    cur: std.ArrayList(Thread) = .empty,
    next: std.ArrayList(Thread) = .empty,
    set: SparseSet = .{ .dense = &.{}, .sparse = &.{}, .len = 0 },
    captures_out: []Capture = &.{},
    cur_half: u1 = 0,
    buffers_ready: bool = false,

    pub fn init(allocator: std.mem.Allocator, nfa: *compiler.NFA, num_captures: usize, flags: common.CompileFlags) VM {
        return .{
            .nfa = nfa,
            .allocator = allocator,
            .num_captures = num_captures,
            .flags = flags,
        };
    }

    /// Allocate the reusable scratch buffers. Call once before `matchAt`/
    /// `find`/`isMatch`. After dedup, each thread list holds at most
    /// `num_states` threads; the slot pool holds two such lists (current +
    /// next) simultaneously.
    pub fn initBuffers(self: *VM) !void {
        if (self.buffers_ready) return;
        const n = self.nfa.states.items.len;
        self.num_states = n;
        self.region_size = 2 * self.num_captures;
        self.slots = try self.allocator.alloc(usize, @max(1, 2 * n * self.region_size));
        self.cur = .empty;
        self.next = .empty;
        try self.cur.ensureTotalCapacity(self.allocator, @max(1, n));
        try self.next.ensureTotalCapacity(self.allocator, @max(1, n));
        self.set = try SparseSet.init(self.allocator, n);
        self.captures_out = try self.allocator.alloc(Capture, @max(1, self.num_captures));
        self.buffers_ready = true;
    }

    pub fn deinit(self: *VM) void {
        if (!self.buffers_ready) return;
        self.allocator.free(self.slots);
        self.cur.deinit(self.allocator);
        self.next.deinit(self.allocator);
        self.set.deinit(self.allocator);
        self.allocator.free(self.captures_out);
        self.buffers_ready = false;
    }

    inline fn regionOf(self: *VM, half: u1, idx: usize) []usize {
        const base = (@as(usize, half) * self.num_states + idx) * self.region_size;
        return self.slots[base .. base + self.region_size];
    }

    /// Helper to compare characters with case-insensitive support
    fn charsMatch(self: *const VM, pattern_char: u8, input_char: u8) bool {
        if (!self.flags.case_insensitive) {
            return pattern_char == input_char;
        }

        const p_lower = if (pattern_char >= 'A' and pattern_char <= 'Z')
            pattern_char + ('a' - 'A')
        else
            pattern_char;

        const i_lower = if (input_char >= 'A' and input_char <= 'Z')
            input_char + ('a' - 'A')
        else
            input_char;

        return p_lower == i_lower;
    }

    /// Add a thread for `state` to `list` (in `half`), deduplicated by state
    /// via the shared sparse set (strict first-writer-wins, preserving
    /// priority/leftmost-longest semantics). Capture slots are copied from
    /// `src` (if given, else cleared) and updated for any capture boundary the
    /// entered state marks.
    fn addThread(
        self: *VM,
        list: *std.ArrayList(Thread),
        half: u1,
        state: compiler.StateId,
        src: ?[]const usize,
        cap_start_pos: usize,
        cap_end_pos: usize,
    ) void {
        if (self.set.contains(state)) return;
        self.set.add(state);

        const idx = list.items.len;
        const reg = self.regionOf(half, idx);
        if (src) |s| {
            @memcpy(reg, s);
        } else {
            @memset(reg, NO_SLOT);
        }

        const st = self.nfa.getState(state);
        if (st.capture_start) |cap_idx| {
            if (cap_idx > 0 and cap_idx <= self.num_captures) {
                reg[cap_idx - 1] = cap_start_pos;
            }
        }
        if (st.capture_end) |cap_idx| {
            if (cap_idx > 0 and cap_idx <= self.num_captures) {
                reg[self.num_captures + cap_idx - 1] = cap_end_pos;
            }
        }

        list.appendAssumeCapacity(.{ .state = state });
    }

    fn anchorMatches(self: *VM, anchor_type: anytype, input: []const u8, pos: usize) bool {
        return switch (anchor_type) {
            .start_line => if (self.flags.multiline)
                pos == 0 or (pos > 0 and input[pos - 1] == '\n')
            else
                pos == 0,
            .end_line => if (self.flags.multiline)
                pos == input.len or (pos < input.len and input[pos] == '\n')
            else
                pos == input.len,
            .start_text => pos == 0,
            .end_text => pos == input.len,
            .word_boundary => self.isWordBoundary(input, pos),
            .non_word_boundary => !self.isWordBoundary(input, pos),
        };
    }

    /// Expand epsilon/anchor transitions of every thread already in `list`
    /// (worklist over the growing list). Dedup via the shared sparse set.
    fn epsilonClosure(self: *VM, list: *std.ArrayList(Thread), half: u1, input: []const u8, pos: usize) void {
        var i: usize = 0;
        while (i < list.items.len) : (i += 1) {
            const t = list.items[i];
            const state = self.nfa.getState(t.state);
            for (state.transitions.items) |transition| {
                switch (transition.transition_type) {
                    .epsilon => {
                        if (self.set.contains(transition.to)) continue;
                        const src = self.regionOf(half, i);
                        self.addThread(list, half, transition.to, src, pos, pos);
                    },
                    .anchor => {
                        if (self.anchorMatches(transition.data.anchor, input, pos)) {
                            if (self.set.contains(transition.to)) continue;
                            const src = self.regionOf(half, i);
                            self.addThread(list, half, transition.to, src, pos, pos);
                        }
                    },
                    else => {},
                }
            }
        }
    }

    fn recordMatch(self: *VM, input: []const u8, reg: []const usize) void {
        var i: usize = 0;
        while (i < self.num_captures) : (i += 1) {
            const cs = reg[i];
            const ce = reg[self.num_captures + i];
            if (cs != NO_SLOT and ce != NO_SLOT and cs <= ce and ce <= input.len) {
                self.captures_out[i] = .{ .start = cs, .end = ce, .text = input[cs..ce] };
            } else {
                self.captures_out[i] = .{ .start = 0, .end = 0, .text = input[0..0] };
            }
        }
    }

    /// Check if the pattern matches at a specific position in the input.
    /// Returns the longest match starting exactly at `start_pos` (greedy),
    /// matching the previous engine's semantics.
    pub fn matchAt(self: *VM, input: []const u8, start_pos: usize) !?MatchResult {
        std.debug.assert(self.buffers_ready);

        self.cur.clearRetainingCapacity();
        self.next.clearRetainingCapacity();
        self.set.clear();
        self.cur_half = 0;

        // Seed the initial thread at the start state.
        self.addThread(&self.cur, self.cur_half, self.nfa.start_state, null, start_pos, start_pos);
        self.epsilonClosure(&self.cur, self.cur_half, input, start_pos);

        var pos = start_pos;
        var have_match = false;
        var match_end: usize = start_pos;

        while (pos <= input.len) {
            // Accept check: first (highest-priority) accepting thread wins;
            // a strictly longer match at a later pos overwrites it (greedy).
            for (self.cur.items, 0..) |t, i| {
                if (self.nfa.getState(t.state).is_accepting) {
                    self.recordMatch(input, self.regionOf(self.cur_half, i));
                    have_match = true;
                    match_end = pos;
                    break;
                }
            }

            if (pos >= input.len) break;

            const c = input[pos];
            const nh: u1 = 1 - self.cur_half;
            self.set.clear();
            self.next.clearRetainingCapacity();

            for (self.cur.items, 0..) |t, i| {
                const state = self.nfa.getState(t.state);
                for (state.transitions.items) |transition| {
                    const matched = switch (transition.transition_type) {
                        .char => self.charsMatch(transition.data.char, c),
                        .any => if (self.flags.dot_all) true else c != '\n',
                        .char_class => transition.data.char_class.matches(c),
                        .anchor => false,
                        .epsilon => false,
                    };
                    if (matched) {
                        const src = self.regionOf(self.cur_half, i);
                        self.addThread(&self.next, nh, transition.to, src, pos, pos + 1);
                    }
                }
            }

            self.epsilonClosure(&self.next, nh, input, pos + 1);

            // Swap current/next.
            const tmp = self.cur;
            self.cur = self.next;
            self.next = tmp;
            self.cur_half = nh;

            pos += 1;

            // No live threads remain: no further match can start from this
            // start_pos, so the longest match found so far is final.
            if (self.cur.items.len == 0) break;
        }

        if (!have_match) return null;
        return MatchResult{
            .start = start_pos,
            .end = match_end,
            .captures = self.captures_out[0..self.num_captures],
        };
    }

    /// Find the first (leftmost) match anywhere in the input.
    pub fn find(self: *VM, input: []const u8) !?MatchResult {
        var pos: usize = 0;
        while (pos <= input.len) : (pos += 1) {
            if (try self.matchAt(input, pos)) |result| {
                return result;
            }
        }
        return null;
    }

    /// Check if the pattern matches anywhere in the input
    pub fn isMatch(self: *VM, input: []const u8) !bool {
        if (try self.find(input)) |_| {
            return true;
        }
        return false;
    }

    fn isWordBoundary(self: *VM, input: []const u8, pos: usize) bool {
        _ = self;
        const before_is_word = if (pos > 0) common.CharClasses.word.matches(input[pos - 1]) else false;
        const after_is_word = if (pos < input.len) common.CharClasses.word.matches(input[pos]) else false;
        return before_is_word != after_is_word;
    }
};

test "vm match literal" {
    const allocator = std.testing.allocator;

    // Create simple NFA for "a"
    var nfa = compiler.NFA.init(allocator);
    defer nfa.deinit();

    const s0 = try nfa.addState();
    const s1 = try nfa.addState();

    nfa.start_state = s0;
    try nfa.markAccepting(s1);

    var state0 = nfa.getState(s0);
    try state0.addTransition(compiler.Transition.char('a', s1));

    var vm = VM.init(allocator, &nfa, 0, .{});
    try vm.initBuffers();
    defer vm.deinit();
    const result = try vm.matchAt("a", 0);
    try std.testing.expect(result != null);
    if (result) |res| {
        try std.testing.expectEqual(@as(usize, 0), res.start);
        try std.testing.expectEqual(@as(usize, 1), res.end);
    }
}

test "vm find in string" {
    const allocator = std.testing.allocator;

    // Create simple NFA for "b"
    var nfa = compiler.NFA.init(allocator);
    defer nfa.deinit();

    const s0 = try nfa.addState();
    const s1 = try nfa.addState();

    nfa.start_state = s0;
    try nfa.markAccepting(s1);

    var state0 = nfa.getState(s0);
    try state0.addTransition(compiler.Transition.char('b', s1));

    var vm = VM.init(allocator, &nfa, 0, .{});
    try vm.initBuffers();
    defer vm.deinit();
    const result = try vm.find("abc");
    try std.testing.expect(result != null);
    if (result) |res| {
        try std.testing.expectEqual(@as(usize, 1), res.start);
        try std.testing.expectEqual(@as(usize, 2), res.end);
    }
}
