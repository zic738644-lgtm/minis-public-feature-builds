#ifndef IR_PATCH_TRANSACTION_HPP
#define IR_PATCH_TRANSACTION_HPP
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace irpatch {
enum class Outcome { ready, rollback_complete, uncertain };
enum class Stage { validation, preflight, cave, dirty, site, complete, busy, terminal };
struct Plan {
  std::uintptr_t cave, dirty, site;
  std::uint8_t cave_before[16], cave_after[16];
  std::uint8_t dirty_before[4], dirty_after[4];
  std::uint8_t site_before[4], site_after[4];
};
// All callbacks are synchronous, nonthrowing. write MAY change bytes on false.
// Caller serializes competing writers for the entire transaction. flush includes
// the platform instruction-cache operation; core always fences, flushes, reads.
struct IO {
  void *context;
  bool (*read)(void *, std::uintptr_t, void *, std::size_t);
  bool (*write)(void *, std::uintptr_t, const void *, std::size_t);
  bool (*flush)(void *, std::uintptr_t, std::size_t);
  bool (*rx)(void *, std::uintptr_t, std::size_t);
  void (*pass_through)(void *); // Synchronous inhibition, not policy revocation.
  bool (*pass_through_closed)(void *); // Verify actual adapter admission state.
};
struct Result {
  Outcome outcome;
  Stage stage;
  bool site_attempted, cave_retained;
  bool ready() const { return outcome == Outcome::ready; }
};
class Transaction {
  std::atomic<bool> running_, attempted_, ready_;
  bool finished_;
  Result last_;
  struct Check { bool ok; };
  static bool same(const void *a, const void *b, std::size_t n) {
    return std::memcmp(a,b,n)==0;
  }
  static bool read_is(const IO &io, std::uintptr_t a, const void *b, std::size_t n) {
    std::uint8_t actual[16] = {};
    return io.read(io.context,a,actual,n) && same(actual,b,n);
  }
  static bool range(std::uintptr_t a, std::size_t n) {
    return a && !(a&3u) && a <= UINTPTR_MAX-n;
  }
  static bool overlap(std::uintptr_t a, std::size_t n, std::uintptr_t b, std::size_t m) {
    return a < b+m && b < a+n;
  }
  static Check write_observe(const IO &io, std::uintptr_t a, const void *bytes, std::size_t n) {
    const bool written = io.write(io.context,a,bytes,n);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    const bool flushed = io.flush(io.context,a,n);
    std::uint8_t actual[16] = {};
    const bool read = io.read(io.context,a,actual,n);
    const bool executable = io.rx(io.context,a,n);
    return Check{written && flushed && read && same(actual,bytes,n) && executable};
  }
  // Never overwrite partial/foreign bytes. A failed write is NOT a no-op.
  static bool restore(const IO &io, std::uintptr_t a, const void *before,
                      const void *owned, std::size_t n) {
    std::uint8_t actual[16] = {};
    if (!io.read(io.context,a,actual,n)) return false;
    if (same(actual,before,n)) return io.rx(io.context,a,n);
    if (!same(actual,owned,n)) return false; // GUARD_FOREIGN
    return write_observe(io,a,before,n).ok;
  }
  Result finish(const IO &io, const Plan &p, Stage stage, bool cave_touched,
                bool dirty_touched, bool site_touched) {
    ready_.store(false,std::memory_order_release);
    io.pass_through(io.context);
    bool clean = io.pass_through_closed(io.context);
    if (site_touched) clean = restore(io,p.site,p.site_before,p.site_after,4) && clean;
    if (dirty_touched) clean = restore(io,p.dirty,p.dirty_before,p.dirty_after,4) && clean;
    const bool retain = attempted_.load(std::memory_order_acquire);
    if (cave_touched && !retain) // GUARD_CAVE_LIFETIME
      clean = restore(io,p.cave,p.cave_before,p.cave_after,16) && clean;
    if (retain) clean = false; // No proof that any published execution drained.
    // A conflict at an untouched address also forbids rollback_complete.
    const bool cave_original = read_is(io,p.cave,p.cave_before,16);
    const bool dirty_original = read_is(io,p.dirty,p.dirty_before,4);
    const bool site_original = read_is(io,p.site,p.site_before,4);
    const bool cave_rx = io.rx(io.context,p.cave,16);
    const bool dirty_rx = io.rx(io.context,p.dirty,4);
    const bool site_rx = io.rx(io.context,p.site,4);
    clean = clean && cave_original && dirty_original && site_original && cave_rx && dirty_rx && site_rx;
    last_ = Result{clean ? Outcome::rollback_complete : Outcome::uncertain,stage,retain,retain};
    finished_ = true;
    return last_;
  }
public:
  Transaction() : running_(false), attempted_(false), ready_(false), finished_(false),
    last_{Outcome::uncertain,Stage::validation,false,false} {}
  Transaction(const Transaction &) = delete;
  Transaction &operator=(const Transaction &) = delete;
  bool ready() const { return ready_.load(std::memory_order_acquire); }
  bool site_attempted() const { return attempted_.load(std::memory_order_acquire); }
  // Persistent one-shot object: MUST NOT reconstruct/retry it for the same sites.
  Result run(const Plan &p, const IO &io) {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected,true,std::memory_order_acq_rel))
      return Result{Outcome::uncertain,Stage::busy,site_attempted(),site_attempted()};
    struct Unlock { std::atomic<bool> &v; ~Unlock(){v.store(false,std::memory_order_release);} } unlock{running_};
    // B02: one-shot means no cached SUCCESS on replay. Admission may have
    // changed since initial return. No new writes and no unsafe live unpatch.
    if (finished_) return last_.ready()
      ? Result{Outcome::uncertain,Stage::terminal,site_attempted(),site_attempted()}
      : last_;
    if (!io.read || !io.write || !io.flush || !io.rx || !io.pass_through || !io.pass_through_closed) {
      finished_=true;
      return last_;
    }
    io.pass_through(io.context);
    if (!io.pass_through_closed(io.context)) { finished_=true; return last_; }
    if (!range(p.cave,16) || !range(p.dirty,4) || !range(p.site,4) ||
        overlap(p.cave,16,p.dirty,4) || overlap(p.cave,16,p.site,4) || overlap(p.dirty,4,p.site,4) ||
        same(p.cave_before,p.cave_after,16) || same(p.dirty_before,p.dirty_after,4) || same(p.site_before,p.site_after,4)) {
      finished_=true;
      return last_;
    }
    if (!read_is(io,p.cave,p.cave_before,16) || !read_is(io,p.dirty,p.dirty_before,4) ||
        !read_is(io,p.site,p.site_before,4) || !io.rx(io.context,p.cave,16) ||
        !io.rx(io.context,p.dirty,4) || !io.rx(io.context,p.site,4)) {
      last_=Result{Outcome::uncertain,Stage::preflight,false,false}; finished_=true; return last_;
    }
    if (!read_is(io,p.cave,p.cave_before,16)) return finish(io,p,Stage::cave,false,false,false);
    if (!write_observe(io,p.cave,p.cave_after,16).ok) return finish(io,p,Stage::cave,true,false,false);
    if (!read_is(io,p.dirty,p.dirty_before,4)) return finish(io,p,Stage::dirty,true,false,false);
    if (!write_observe(io,p.dirty,p.dirty_after,4).ok) return finish(io,p,Stage::dirty,true,true,false);
    // Revalidate all dependencies immediately before the irreversible publish.
    if (!read_is(io,p.cave,p.cave_after,16) || !read_is(io,p.dirty,p.dirty_after,4) ||
        !read_is(io,p.site,p.site_before,4)) return finish(io,p,Stage::site,true,true,false);
    attempted_.store(true,std::memory_order_release); // BEFORE invoking any writer.
    if (!write_observe(io,p.site,p.site_after,4).ok) return finish(io,p,Stage::site,true,true,true);
    // Re-read dependencies: writing site may itself trigger synchronous changes.
    if (!read_is(io,p.cave,p.cave_after,16) || !read_is(io,p.dirty,p.dirty_after,4) ||
        !read_is(io,p.site,p.site_after,4) || !io.rx(io.context,p.cave,16) ||
        !io.rx(io.context,p.dirty,4) || !io.rx(io.context,p.site,4))
      return finish(io,p,Stage::site,true,true,true);
    // B02: site writer may have synchronously altered admission state.
    // Inhibit and independently verify BEFORE publishing transaction readiness.
    io.pass_through(io.context);
    if (!io.pass_through_closed(io.context)) return finish(io,p,Stage::site,true,true,true);
    ready_.store(true,std::memory_order_release); // GUARD_READY
    finished_=true;
    last_=Result{Outcome::ready,Stage::complete,true,true};
    return last_;
  }
};
} // namespace irpatch
#endif
