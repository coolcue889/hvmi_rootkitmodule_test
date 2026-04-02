// hvmi/daemon/src/rootkitbehavior.h
#pragma once

#include <introcore.h>

#include <cstddef>
#include <string>

// Rootkit behavior baseline (daemon-side):
//  - Loads a JSON policy from /var/lib/hvmi/policy/rootkit_behavior.json (preferred)
//    or /var/lib/hvmi/behavior_base/rootkit_behavior.json (legacy fallback)
//  - Aggregates rootkit behavior events per window and emits one alert per key/window
//  - Uses introcore's modifier trust state to select policy levels (daemon does not maintain its own trust state)
class RootkitBehaviorBaseline
{
public:
    static RootkitBehaviorBaseline &instance();

    struct Status
    {
        bool policyLoaded = false;
        unsigned long long policyVersion = 0;
        std::string policyPath;
        std::string aggLogPath;
        int flushIntervalSec = 0;
        std::size_t maxEntries = 0;
        std::size_t activeKeys = 0;
        std::size_t pendingExpiredKeys = 0;
        unsigned long long evictedKeys = 0;
    };

    // Fast-path entry point called from RootkitAnalyzer::analyze.
    // Must remain lightweight (no heavy parsing/IO on the hot path).
    void onEvent(const EVENT_ROOTKIT_VIOLATION &info,
                 const std::string &eventUUID);

    // Debug/test helpers (safe to call from the daemon debug-pipe thread).
    bool reloadPolicy();
    void flushAllNow();
    void clear();
    Status getStatus() const;

private:
    RootkitBehaviorBaseline();
    ~RootkitBehaviorBaseline();

    RootkitBehaviorBaseline(const RootkitBehaviorBaseline &) = delete;
    RootkitBehaviorBaseline &operator=(const RootkitBehaviorBaseline &) = delete;

    struct Impl;
    Impl *impl_;
};
