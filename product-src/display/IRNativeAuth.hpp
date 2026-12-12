#ifndef IR_NATIVE_AUTH_HPP
#define IR_NATIVE_AUTH_HPP
#include <atomic>
#include <cstdint>
#include <limits>
#include <type_traits>

// C++11, header-only. No allocation, locks, callbacks or platform identity.
// Unsupported non-lock-free targets fail compilation rather than hide a lock.
static_assert(
    (std::is_same<std::uint64_t, unsigned long>::value && ATOMIC_LONG_LOCK_FREE == 2) ||
    (std::is_same<std::uint64_t, unsigned long long>::value && ATOMIC_LLONG_LOCK_FREE == 2) ||
    (std::is_same<std::uint64_t, unsigned int>::value && ATOMIC_INT_LOCK_FREE == 2),
    "IRNativeAuth requires always-lock-free uint64_t atomics");

class IRNativeAuth final {
public:
    struct Snapshot {
        bool live;
        std::uint64_t state, revision, expiry;
    };

    IRNativeAuth() noexcept : state_(0), ticketTag_(0), expiry_(0), policyRevision_(0) {}
    IRNativeAuth(const IRNativeAuth&) = delete;
    IRNativeAuth& operator=(const IRNativeAuth&) = delete;

    // Exactly ONE serialized main publisher, including the complete transaction:
    // begin() at START of policy read -> read policy -> publish(expected,...).
    // Do not reuse expected for a later transaction; failed publish is not retried.
    // Any threads may revoke/revokeIf/snapshot. Destruction requires quiescence.
    std::uint64_t begin() const noexcept { return state_.load(); }

    // revision is an opaque policy value (zero is allowed). deadline and now use
    // the same monotonic, nonwrapping caller clock. deadline <= now is invalid.
    // Invalid parameters revoke ONLY the captured generation, never a new ticket.
    // seq_cst is intentional: tag-before-fields and both reader validations share
    // one atomic order; weaker per-field acquire/release is not substituted here.
    bool publish(std::uint64_t expected, std::uint64_t revision,
                 std::uint64_t deadline, std::uint64_t now) noexcept {
        const std::uint64_t step = (expected & 1U) ? 2U : 3U;
        if (deadline <= now || expected >= ceiling() || expected > ceiling() - step) {
            revokeIf(expected);
            return false;
        }
        if (state_.load() != expected) return false;
        const std::uint64_t odd = expected + step;
        ticketTag_.store(odd); // INVALIDATE_BEFORE_FIELDS
#ifdef IR_NATIVE_AUTH_TEST_HOOK
        IR_NATIVE_AUTH_TEST_HOOK(1);
#endif
        expiry_.store(deadline);
#ifdef IR_NATIVE_AUTH_TEST_HOOK
        IR_NATIVE_AUTH_TEST_HOOK(2);
#endif
        policyRevision_.store(revision);
#ifdef IR_NATIVE_AUTH_TEST_HOOK
        IR_NATIVE_AUTH_TEST_HOOK(3);
#endif
        // No retry: a concurrent revoke must win over this policy read.
        return state_.compare_exchange_strong(expected, odd); // PUBLISH_CAS
    }

    void revoke() noexcept {
        std::uint64_t current = state_.load();
        while (current < ceiling()) {
            const std::uint64_t next = revokedSuccessor(current);
            if (state_.compare_exchange_weak(current, next)) return;
        }
    }

    // Independent watchdog uses the state captured by its own snapshot.
    // A stale watchdog cannot revoke a subsequent ticket; no CAS retry.
    bool revokeIf(std::uint64_t expected) noexcept {
        if (expected >= ceiling()) return false;
        const std::uint64_t next = revokedSuccessor(expected);
        return state_.compare_exchange_strong(expected, next);
    }

    // Hot callback: bounded atomic loads only. Invalid snapshots expose no fields.
    // A live result is a coherent observation, not a lease preventing future
    // revocation. Caller separately checks native flags bit6 (never changes bit11),
    // profile/thermal stamps and conflicts, and must not cache authorization.
    Snapshot snapshot(std::uint64_t now) const noexcept {
        const std::uint64_t firstState = state_.load();
        const std::uint64_t firstTag = ticketTag_.load();
#ifdef IR_NATIVE_AUTH_TEST_HOOK
        IR_NATIVE_AUTH_TEST_HOOK(4);
#endif
        const std::uint64_t deadline = expiry_.load();
#ifdef IR_NATIVE_AUTH_TEST_HOOK
        IR_NATIVE_AUTH_TEST_HOOK(5);
#endif
        const std::uint64_t revision = policyRevision_.load();
        const std::uint64_t lastState = state_.load();
        const std::uint64_t lastTag = ticketTag_.load();
        const bool coherent = firstState == lastState && firstTag == lastTag &&
                              firstState == firstTag;
        if (coherent && (firstState & 1U) && firstState < ceiling() && now < deadline)
            return Snapshot{true, firstState, revision, deadline};
        return Snapshot{false, lastState, 0, 0};
    }

private:
    static constexpr std::uint64_t ceiling() noexcept {
        return (std::numeric_limits<std::uint64_t>::max)() - 1U;
    }
    static std::uint64_t revokedSuccessor(std::uint64_t value) noexcept {
        return value + ((value & 1U) ? 1U : 2U);
    }
    std::atomic<std::uint64_t> state_, ticketTag_, expiry_, policyRevision_;
#ifdef IR_NATIVE_AUTH_TESTING
    friend struct IRNativeAuthTestFixture;
#endif
};
#endif
