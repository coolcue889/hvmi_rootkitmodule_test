// hvmi/daemon/src/rootkitanalyzer.cpp
#include "rootkitanalyzer.h"
#include "rootkitbehavior.h"
#include <bdvmi/logger.h>
#include <mutex>
#include <unordered_set>

namespace
{
const char *rootkitEventTypeToString(ROOTKIT_EVENT_TYPE type)
{
    switch (type)
    {
        case rkEventHiddenProcess:       return "hidden_process";
        case rkEventHiddenModule:        return "hidden_module";
        case rkEventHiddenSocket:        return "hidden_socket";
        case rkEventCredEscalation:      return "cred_escalation";
        case rkEventCredSuspiciousShare: return "cred_suspicious_share";
        case rkEventAnchorTamper:        return "anchor_tamper";
        case rkEventSuspiciousHook:      return "suspicious_hook";
        case rkEventGhostCode:           return "ghost_code";
        case rkEventOther:
        default:                         return "other";
    }
}


// 为可疑 inline hook 执行日志做一个简单的“只打印一次/每个锚点”去重,
// 避免在高频路径上刷屏 journalctl。AnchorTamper 仍然每次记录。
class SuspiciousHookLogger
{
public:
    static SuspiciousHookLogger &instance()
    {
        static SuspiciousHookLogger inst;
        return inst;
    }

    bool shouldLog(const EVENT_ROOTKIT_VIOLATION &info)
    {
        if (info.EventType != rkEventSuspiciousHook)
        {
            // 非 suspicious_hook 事件不做去重。
            return true;
        }

        std::lock_guard<std::mutex> lock(mutex_);

        // 使用 RuleName 作为 key，即每个锚点 (func_xxx) 只在首次执行时打印一条。
        const std::string key(info.RuleName);
        auto it = seen_.find(key);
        if (it != seen_.end())
        {
            return false;
        }

        seen_.insert(key);
        return true;
    }

private:
    SuspiciousHookLogger()  = default;
    ~SuspiciousHookLogger() = default;

    std::mutex              mutex_;
    std::unordered_set<std::string> seen_;
};

} // namespace

void RootkitAnalyzer::analyze(const EVENT_ROOTKIT_VIOLATION &info,
                              const std::string &eventUUID)
{
    // Behavior baseline (window aggregation + trust) consumes all events, regardless of daemon-side log dedup.
    RootkitBehaviorBaseline::instance().onEvent(info, eventUUID);

    const char *typeStr = rootkitEventTypeToString(info.EventType);

    // 对 suspicious_hook 事件做一次简单的“每个锚点只打印一条”去重, 避免刷屏。
    if (!SuspiciousHookLogger::instance().shouldLog(info))
    {
        return;
    }

    bdvmi::logger << bdvmi::DEBUG
                  << "BDINT [rootkit-analyzer]: type = " << typeStr
                  << ", rule_id = '" << info.RuleId << "'"
                  << ", severity = " << std::dec << info.Severity
                  << ", eventUUID = " << eventUUID
                  << std::flush;
}
