// hvmi/daemon/src/rootkitanalyzer.cpp
#include "rootkitanalyzer.h"
#include <chrono>
#include <ctime>
#include <cstdlib>
#include <bdvmi/logger.h>
#include <fstream>
#include <mutex>
#include <unordered_set>
#include <cstdio>

namespace
{
// 将 INTRO_MODULE.Name (WCHAR[]) 简单收窄为 ASCII 字符串; 对非 ASCII 字符用 '?' 代替。
static std::string
NarrowModuleName(
    const WCHAR *name,
    size_t maxLen
    )
{
    std::string out;

    if (nullptr == name)
    {
        return out;
    }

    for (size_t i = 0; i < maxLen && name[i] != 0; ++i)
    {
        WCHAR ch = name[i];

        if (ch <= 0x7f)
        {
            out.push_back(static_cast<char>(ch));
        }
        else
        {
            out.push_back('?');
        }
    }

    return out;
}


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


// 简单的基线变化持久化: 将 rkEventAnchorTamper 事件以 JSON Lines 形式写入一个文件。
// 文件路径可以通过环境变量 HVMI_ROOTKIT_BASELINE_LOG 覆盖, 默认在当前工作目录下
// 使用 "rootkit_baseline.json"。
class BaselineFileLogger
{
public:
    static BaselineFileLogger &instance()
    {
        static BaselineFileLogger inst;
        return inst;
    }

    void logAnchorDiff(const EVENT_ROOTKIT_VIOLATION &info,
                       const std::string & /*eventUUID*/)
    {
        if (info.EventType != rkEventAnchorTamper)
        {
            return;
        }

        std::lock_guard<std::mutex> lock(mutex_);

        if (!ofs_.is_open())
        {
            const char *path = std::getenv("HVMI_ROOTKIT_BASELINE_LOG");
            if (nullptr == path)
            {
                path = "rootkit_baseline.json";
            }

            ofs_.open(path, std::ios::out | std::ios::app);
            if (!ofs_.is_open())
            {
                bdvmi::logger << bdvmi::WARNING
                              << "BDINT [rootkit-baseline]: failed to open log file '" << path << "'"
                              << std::flush;
                return;
            }
        }

        // 简单的序号, 表示这是第几条 AnchorTamper 记录 (从 0 开始)。
        unsigned long long idx = nextIndex_++;

        // 时间戳 (host 时间, 方便人工分析)
        auto now   = std::chrono::system_clock::now();
        std::time_t tt = std::chrono::system_clock::to_time_t(now);
        char timeBuf[32] = {0};
        std::strftime(timeBuf, sizeof(timeBuf), "%Y-%m-%d %H:%M:%S",
                      std::localtime(&tt));

        // 尝试解析 Originator 模块名 (如果有的话)。
        std::string originModuleName;
        if (info.Originator.Type == introObjectTypeKmModule)
        {
            const INTRO_MODULE &mod = info.Originator.Module;
            if (mod.Valid)
            {
                originModuleName = NarrowModuleName(mod.Name, ALERT_PATH_MAX_LEN);
            }
        }

        // 对 Description 做一个极简转义: 将双引号改成单引号, 避免破坏 JSON。
        std::string desc(info.Description);
        for (char &ch : desc)
        {
            if (ch == '"')
            {
                ch = '\'';
            }
        }

        // old/new 使用 16 进制字符串表示。
        char oldBuf[32] = {0};
        char newBuf[32] = {0};
        std::snprintf(oldBuf, sizeof(oldBuf), "0x%llx",
                      static_cast<unsigned long long>(info.ChangeSummary.OldValue));
        std::snprintf(newBuf, sizeof(newBuf), "0x%llx",
                      static_cast<unsigned long long>(info.ChangeSummary.NewValue));

        // 以 JSON Lines 形式写入一条记录。
        ofs_ << "{"
             << "\"time\":\"" << timeBuf << "\""
             << ",\"type\":\"anchor_tamper\""
             << ",\"idx\":" << idx
             << ",\"anchor\":\"" << info.RuleName << "\""
             << ",\"old\":\"" << oldBuf << "\""
             << ",\"new\":\"" << newBuf << "\""
             << ",\"imageName\":\"" << info.Header.CurrentProcess.ImageName << "\""
             << ",\"originModule\":\"" << originModuleName << "\""
             << ",\"pid\":" << std::dec << info.Header.CurrentProcess.Pid
             << ",\"desc\":\"" << desc << "\""
             << "}"
             << std::endl;
    }

private:
    BaselineFileLogger()
        : nextIndex_(0)
    {
    }

    ~BaselineFileLogger() = default;

    unsigned long long nextIndex_;
    std::mutex  mutex_;
    std::ofstream ofs_;
};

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
    const char *typeStr = rootkitEventTypeToString(info.EventType);

    // 对 suspicious_hook 事件做一次简单的“每个锚点只打印一条”去重, 避免刷屏。
    if (!SuspiciousHookLogger::instance().shouldLog(info))
    {
        // 仍然可以在其他地方消费该事件; 这里只是抑制 daemon 侧 debug 日志。
        BaselineFileLogger::instance().logAnchorDiff(info, eventUUID);
        return;
    }

    bdvmi::logger << bdvmi::DEBUG
                  << "BDINT [rootkit-analyzer]: type = " << typeStr
                  << ", rule_id = '" << info.RuleId << "'"
                  << ", severity = " << std::dec << info.Severity
                  << ", eventUUID = " << eventUUID
                  << std::flush;

    // 对 AnchorTamper 事件进行持久化, 形成 TN 基线变化记录。
    BaselineFileLogger::instance().logAnchorDiff(info, eventUUID);
}
