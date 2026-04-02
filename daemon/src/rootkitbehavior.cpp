// hvmi/daemon/src/rootkitbehavior.cpp
#include "rootkitbehavior.h"
#include "introcoremanager.h"

#include <bdvmi/logger.h>

#include <json/reader.h>
#include <json/writer.h>

#include <chrono>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <algorithm>
#include <experimental/filesystem>
#include <fstream>
#include <iomanip>
#include <list>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <vector>
#include <sys/stat.h>

extern IntrocoreManager *g_guestHandle;

namespace fs = std::experimental::filesystem;

namespace
{
// Behavior baseline policy location:
//  - Preferred: /var/lib/hvmi/policy/rootkit_behavior.json
//  - Legacy (backward compat): /var/lib/hvmi/behavior_base/rootkit_behavior.json
constexpr const char *kPreferredPolicyDir      = "/var/lib/hvmi/policy";
constexpr const char *kLegacyBehaviorBaseDir   = "/var/lib/hvmi/behavior_base";

constexpr const char *kDefaultPolicyPath       = "/var/lib/hvmi/policy/rootkit_behavior.json";
constexpr const char *kLegacyPolicyPath        = "/var/lib/hvmi/behavior_base/rootkit_behavior.json";
constexpr const char *kDefaultAggJsonlPath     = "/var/lib/hvmi/policy/behavior_agg.jsonl";

constexpr const char *kEnvPolicyPath           = "HVMI_ROOTKIT_BEHAVIOR_POLICY";
constexpr const char *kEnvAggJsonlPath         = "HVMI_ROOTKIT_BEHAVIOR_AGG_LOG";

static std::string getEnvOrDefault(const char *envName, const char *defValue)
{
    const char *val = std::getenv(envName);
    if (nullptr != val && val[0] != '\0')
    {
        return std::string(val);
    }

    return std::string(defValue);
}

static bool tryGetEnv(const char *envName, std::string &out)
{
    const char *val = std::getenv(envName);
    if (nullptr != val && val[0] != '\0')
    {
        out.assign(val);
        return true;
    }

    out.clear();
    return false;
}

static void ensureDir(const std::string &path)
{
    std::error_code ec;
    fs::create_directories(path, ec);
}

struct FileSig
{
    std::uint64_t mtime = 0;
    std::uint64_t ctime = 0;
    std::uint64_t size = 0;
    bool valid = false;

    bool operator==(const FileSig &other) const
    {
        return valid == other.valid &&
               mtime == other.mtime &&
               ctime == other.ctime &&
               size == other.size;
    }

    bool operator!=(const FileSig &other) const
    {
        return !(*this == other);
    }
};

static FileSig getFileSig(const std::string &path)
{
    struct stat st = {};
    if (0 != ::stat(path.c_str(), &st))
    {
        return FileSig{};
    }

    FileSig sig;
    sig.valid = true;
    sig.mtime = static_cast<std::uint64_t>(st.st_mtime);
    sig.ctime = static_cast<std::uint64_t>(st.st_ctime);
    sig.size = static_cast<std::uint64_t>(st.st_size);
    return sig;
}

static std::string resolveAutoPolicyPath()
{
    // Prefer the new default path if present; otherwise fallback to the legacy location.
    if (getFileSig(kDefaultPolicyPath).valid)
    {
        return std::string(kDefaultPolicyPath);
    }

    if (getFileSig(kLegacyPolicyPath).valid)
    {
        return std::string(kLegacyPolicyPath);
    }

    // If neither exists, keep the preferred path so the INFO log points to the new location.
    return std::string(kDefaultPolicyPath);
}

static std::string resolvePolicyPath()
{
    std::string envPath;
    if (tryGetEnv(kEnvPolicyPath, envPath))
    {
        return envPath;
    }

    return resolveAutoPolicyPath();
}

static std::string narrowWcharAscii(const WCHAR *name, size_t maxLen)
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

static std::string safeCStr(const char *buf, size_t maxLen)
{
    if (nullptr == buf || 0 == maxLen)
    {
        return std::string();
    }

    size_t n = 0;
    for (; n < maxLen && buf[n] != '\0'; ++n)
    {
        // NOLINT
    }

    return std::string(buf, n);
}

static std::string trim(const std::string &s)
{
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start])))
    {
        ++start;
    }

    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1])))
    {
        --end;
    }

    return s.substr(start, end - start);
}

static std::string extractQuotedValue(const std::string &s, const std::string &prefix)
{
    const size_t pos = s.find(prefix);
    if (pos == std::string::npos)
    {
        return std::string();
    }

    const size_t start = pos + prefix.size();
    const size_t end = s.find('\'', start);
    if (end == std::string::npos || end <= start)
    {
        return std::string();
    }

    return s.substr(start, end - start);
}

static std::string extractHexAfter(const std::string &s, const std::string &prefix)
{
    const size_t pos = s.find(prefix);
    if (pos == std::string::npos)
    {
        return std::string();
    }

    size_t start = pos + prefix.size();
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start])))
    {
        ++start;
    }

    size_t end = start;
    while (end < s.size())
    {
        const char ch = s[end];
        if (std::isalnum(static_cast<unsigned char>(ch)) || ch == 'x')
        {
            ++end;
            continue;
        }
        break;
    }

    if (end <= start)
    {
        return std::string();
    }

    return s.substr(start, end - start);
}

static std::string isoTimeNow()
{
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tmv = {};

    // localtime_r is safer than localtime; daemon is Linux.
    localtime_r(&t, &tmv);

    std::ostringstream oss;
    oss << std::put_time(&tmv, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

static std::string qwordToHex(std::uint64_t value)
{
    std::ostringstream oss;
    oss << "0x" << std::hex << std::setw(16) << std::setfill('0')
        << static_cast<unsigned long long>(value);
    return oss.str();
}

enum class PolicyLevel
{
    Low,
    Normal,
    High
};

static bool parsePolicyLevel(const std::string &s, PolicyLevel &out)
{
    const std::string v = trim(s);
    if (v == "low")    { out = PolicyLevel::Low; return true; }
    if (v == "normal") { out = PolicyLevel::Normal; return true; }
    if (v == "high")   { out = PolicyLevel::High; return true; }
    return false;
}

enum class SeverityMode
{
    InheritMax,
    Fixed
};

static bool parseSeverityMode(const std::string &s, SeverityMode &out)
{
    const std::string v = trim(s);
    if (v == "inherit_max") { out = SeverityMode::InheritMax; return true; }
    if (v == "fixed")       { out = SeverityMode::Fixed; return true; }
    return false;
}

enum class TrustState
{
    Benign,
    Monitored,
    Suspect
};

static TrustState trustStateFromIntrocoreModifierTrust(std::uint32_t raw)
{
    // Mirror LIX_RK_MODIFIER_TRUST_STATE from introcore:
    //  0 unknown, 1 kernel, 2 benign, 3 monitored, 4 suspect.
    switch (raw)
    {
    case 1: // kernel
    case 2: // benign
        return TrustState::Benign;
    case 4: // suspect
        return TrustState::Suspect;
    case 0: // unknown
    case 3: // monitored
    default:
        return TrustState::Monitored;
    }
}

static const char *trustStateToString(TrustState st)
{
    switch (st)
    {
    case TrustState::Benign:    return "benign";
    case TrustState::Monitored: return "monitored";
    case TrustState::Suspect:   return "suspect";
    default:                    return "monitored";
    }
}

static bool parseTrustState(const std::string &s, TrustState &out)
{
    const std::string v = trim(s);
    if (v == "benign")    { out = TrustState::Benign; return true; }
    if (v == "monitored") { out = TrustState::Monitored; return true; }
    if (v == "suspect")   { out = TrustState::Suspect; return true; }
    return false;
}

struct TrustEffect
{
    bool immediateSuspect = false;

    // soft scoring
    int scoreAdd      = 0;
    int suspectScore  = 0;
    int decaySec      = 0;
    int recoverSec    = 0;
};

struct RuleLevel
{
    int windowSec = 60;
    std::uint32_t thresholdCount = 1;
    SeverityMode severityMode = SeverityMode::InheritMax;
    int severityFixed = 0;
    TrustEffect trust;
};

enum class RuleClass
{
    Hard,
    Soft
};

struct Rule
{
    bool enabled = false;
    RuleClass cls = RuleClass::Soft;
    PolicyLevel defaultLevel = PolicyLevel::Normal;

    RuleLevel low;
    RuleLevel normal;
    RuleLevel high;
};

struct OverrideMatch
{
    std::string ruleId;
    std::string module;
    std::string image;
    std::string callsite;
    std::string targetPrefix;
    bool hasTrust = false;
    TrustState trust = TrustState::Monitored;
};

struct OverrideSet
{
    bool hasEnabled = false;
    bool enabled = false;

    bool hasLevel = false;
    PolicyLevel level = PolicyLevel::Normal;

    bool hasThreshold = false;
    std::uint32_t thresholdCount = 0;

    bool hasWindow = false;
    int windowSec = 0;
};

struct OverrideRule
{
    OverrideMatch match;
    OverrideSet set;
};

struct PolicyGlobal
{
    PolicyLevel defaultLevel = PolicyLevel::Normal;
    int flushIntervalSec = 1;
    std::size_t maxEntries = 8192;
    std::string aggLogPath;
};

class BehaviorPolicy
{
public:
    BehaviorPolicy()
        : policyPath_(resolvePolicyPath()),
          aggLogPath_(getEnvOrDefault(kEnvAggJsonlPath, kDefaultAggJsonlPath))
    {
    }

    bool load()
    {
        const std::string path = resolvePolicyPath();
        const FileSig sig = getFileSig(path);

        std::ifstream in(path.c_str());
        if (!in.is_open())
        {
            // Policy missing is not fatal; behavior baseline remains disabled until policy is provided.
            return false;
        }

        std::stringstream ss;
        ss << in.rdbuf();
        const std::string contents = ss.str();

        Json::Value root;
        std::string errs;
        Json::CharReaderBuilder builder;
        std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
        const bool ok = reader->parse(contents.c_str(),
                                      contents.c_str() + contents.size(),
                                      &root,
                                      &errs);
        if (!ok)
        {
            bdvmi::logger << bdvmi::WARNING
                          << "BDINT [rootkit-behavior]: failed to parse policy JSON '"
                          << path << "': " << errs << std::flush;
            return false;
        }

        PolicyGlobal newGlobal;
        std::string newAggLogPath = aggLogPath_;
        std::unordered_map<std::string, Rule> newRules;
        std::vector<OverrideRule> newOverrides;

        if (root.isMember("global") && root["global"].isObject())
        {
            const Json::Value &g = root["global"];

            if (g.isMember("default_level") && g["default_level"].isString())
            {
                PolicyLevel lvl;
                if (parsePolicyLevel(g["default_level"].asString(), lvl))
                {
                    newGlobal.defaultLevel = lvl;
                }
            }

            if (g.isMember("flush_interval_sec") && g["flush_interval_sec"].isInt())
            {
                newGlobal.flushIntervalSec = std::max(1, g["flush_interval_sec"].asInt());
            }

            if (g.isMember("max_entries") && g["max_entries"].isUInt())
            {
                newGlobal.maxEntries = std::max<std::size_t>(128u, g["max_entries"].asUInt());
            }

            if (g.isMember("agg_log_path") && g["agg_log_path"].isString())
            {
                newAggLogPath = g["agg_log_path"].asString();
            }

            // "trust_path" was used by an older daemon-side trust cache; it is intentionally ignored now.
        }

        if (root.isMember("rules") && root["rules"].isObject())
        {
            const Json::Value &rulesObj = root["rules"];
            for (const std::string &ruleId : rulesObj.getMemberNames())
            {
                const Json::Value &rv = rulesObj[ruleId];
                if (!rv.isObject())
                {
                    continue;
                }

                Rule rule;
                rule.enabled = rv.isMember("enabled") ? rv["enabled"].asBool() : false;

                // class: hard/soft
                if (rv.isMember("class") && rv["class"].isString())
                {
                    const std::string cls = rv["class"].asString();
                    rule.cls = (cls == "hard") ? RuleClass::Hard : RuleClass::Soft;
                }

                rule.defaultLevel = newGlobal.defaultLevel;
                if (rv.isMember("default_level") && rv["default_level"].isString())
                {
                    PolicyLevel lvl;
                    if (parsePolicyLevel(rv["default_level"].asString(), lvl))
                    {
                        rule.defaultLevel = lvl;
                    }
                }

                if (rv.isMember("levels") && rv["levels"].isObject())
                {
                    parseRuleLevel(rv["levels"], "low", rule.low);
                    parseRuleLevel(rv["levels"], "normal", rule.normal);
                    parseRuleLevel(rv["levels"], "high", rule.high);
                }

                newRules[ruleId] = rule;
            }
        }

        if (root.isMember("overrides") && root["overrides"].isArray())
        {
            for (const auto &ov : root["overrides"])
            {
                if (!ov.isObject())
                {
                    continue;
                }

                OverrideRule o;

                if (ov.isMember("match") && ov["match"].isObject())
                {
                    const Json::Value &m = ov["match"];
                    if (m.isMember("rule_id") && m["rule_id"].isString()) o.match.ruleId = m["rule_id"].asString();
                    if (m.isMember("module") && m["module"].isString()) o.match.module = m["module"].asString();
                    if (m.isMember("image") && m["image"].isString()) o.match.image = m["image"].asString();
                    if (m.isMember("callsite") && m["callsite"].isString()) o.match.callsite = m["callsite"].asString();
                    if (m.isMember("target_prefix") && m["target_prefix"].isString()) o.match.targetPrefix = m["target_prefix"].asString();
                    if (m.isMember("trust") && m["trust"].isString())
                    {
                        TrustState st;
                        if (parseTrustState(m["trust"].asString(), st))
                        {
                            o.match.hasTrust = true;
                            o.match.trust = st;
                        }
                    }
                }

                if (ov.isMember("set") && ov["set"].isObject())
                {
                    const Json::Value &s = ov["set"];
                    if (s.isMember("enabled") && s["enabled"].isBool())
                    {
                        o.set.hasEnabled = true;
                        o.set.enabled = s["enabled"].asBool();
                    }

                    if (s.isMember("level") && s["level"].isString())
                    {
                        PolicyLevel lvl;
                        if (parsePolicyLevel(s["level"].asString(), lvl))
                        {
                            o.set.hasLevel = true;
                            o.set.level = lvl;
                        }
                    }

                    if (s.isMember("threshold_count") && s["threshold_count"].isUInt())
                    {
                        o.set.hasThreshold = true;
                        o.set.thresholdCount = s["threshold_count"].asUInt();
                    }

                    if (s.isMember("window_sec") && s["window_sec"].isInt())
                    {
                        o.set.hasWindow = true;
                        o.set.windowSec = std::max(1, s["window_sec"].asInt());
                    }
                }

                newOverrides.push_back(o);
            }
        }

        const std::size_t loadedRules = newRules.size();

        {
            std::lock_guard<std::mutex> lock(mutex_);
            policyPath_ = path;
            global_ = newGlobal;
            aggLogPath_ = newAggLogPath;
            rules_.swap(newRules);
            overrides_.swap(newOverrides);
            loaded_ = true;
            version_++;
            if (sig.valid)
            {
                lastSeenSig_ = sig;
            }
        }

        bdvmi::logger << bdvmi::INFO
                      << "BDINT [rootkit-behavior]: loaded policy '"
                      << path << "', version=" << std::dec << version()
                      << ", rules=" << std::dec << loadedRules
                      << std::flush;

        return true;
    }

    bool reloadIfChanged(bool force)
    {
        const std::string path = resolvePolicyPath();
        const FileSig sig = getFileSig(path);
        if (!sig.valid)
        {
            return false;
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (!force && path == policyPath_ && sig == lastSeenSig_)
            {
                return false;
            }
            policyPath_ = path;
            lastSeenSig_ = sig;
        }

        return load();
    }

    bool isLoaded() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return loaded_;
    }

    unsigned long long version() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return version_;
    }

    std::string policyPath() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return policyPath_;
    }

    int flushIntervalSec() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return global_.flushIntervalSec;
    }

    std::size_t maxEntries() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return global_.maxEntries;
    }

    std::string aggLogPath() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return aggLogPath_;
    }

    struct Decision
    {
        bool enabled = false;
        PolicyLevel level = PolicyLevel::Normal;
        RuleClass cls = RuleClass::Soft;
        RuleLevel cfg;
    };

    bool getFixedSeverityForLevel(const std::string &ruleId, PolicyLevel level, int &outSeverityFixed) const
    {
        std::lock_guard<std::mutex> lock(mutex_);

        auto it = rules_.find(ruleId);
        if (it == rules_.end())
        {
            return false;
        }

        const Rule &rule = it->second;
        const RuleLevel *cfg = nullptr;
        switch (level)
        {
        case PolicyLevel::Low:    cfg = &rule.low; break;
        case PolicyLevel::Normal: cfg = &rule.normal; break;
        case PolicyLevel::High:   cfg = &rule.high; break;
        default:                  cfg = &rule.normal; break;
        }

        if (nullptr == cfg || cfg->severityMode != SeverityMode::Fixed)
        {
            return false;
        }

        outSeverityFixed = std::max(0, cfg->severityFixed);
        if (outSeverityFixed > 100)
        {
            outSeverityFixed = 100;
        }
        return true;
    }

    Decision decide(const std::string &ruleId,
                    const std::string &moduleName,
                    const std::string &imageName,
                    const std::string &callsiteKey,
                    const std::string &targetKey,
                    TrustState trustState) const
    {
        std::lock_guard<std::mutex> lock(mutex_);

        Decision d;

        auto it = rules_.find(ruleId);
        if (it == rules_.end())
        {
            return d;
        }

        const Rule &rule = it->second;
        d.enabled = rule.enabled;
        d.level = rule.defaultLevel;
        d.cls = rule.cls;

        // Trust-based default level mapping:
        //  - benign  => low    (relax)
        //  - suspect => high   (tighten)
        if (trustState == TrustState::Benign)
        {
            d.level = PolicyLevel::Low;
        }
        else if (trustState == TrustState::Suspect)
        {
            d.level = PolicyLevel::High;
        }

        // Apply overrides in order.
        for (const OverrideRule &ov : overrides_)
        {
            if (!ov.match.ruleId.empty() && ov.match.ruleId != ruleId) continue;
            if (ov.match.hasTrust && ov.match.trust != trustState) continue;
            if (!ov.match.module.empty() && ov.match.module != moduleName) continue;
            if (!ov.match.image.empty() && ov.match.image != imageName) continue;
            if (!ov.match.callsite.empty() && ov.match.callsite != callsiteKey) continue;
            if (!ov.match.targetPrefix.empty())
            {
                if (targetKey.rfind(ov.match.targetPrefix, 0) != 0) continue;
            }

            if (ov.set.hasEnabled) d.enabled = ov.set.enabled;
            if (ov.set.hasLevel) d.level = ov.set.level;
        }

        // Trust tightening: suspect subject => force high level (unless disabled by policy).
        if (d.enabled && trustState == TrustState::Suspect)
        {
            d.level = PolicyLevel::High;
        }

        const RuleLevel *cfg = nullptr;
        switch (d.level)
        {
        case PolicyLevel::Low:    cfg = &rule.low; break;
        case PolicyLevel::Normal: cfg = &rule.normal; break;
        case PolicyLevel::High:   cfg = &rule.high; break;
        default:                  cfg = &rule.normal; break;
        }

        if (nullptr != cfg)
        {
            d.cfg = *cfg;
        }

        // Apply threshold/window overrides after selecting the base level config.
        for (const OverrideRule &ov : overrides_)
        {
            if (!ov.match.ruleId.empty() && ov.match.ruleId != ruleId) continue;
            if (ov.match.hasTrust && ov.match.trust != trustState) continue;
            if (!ov.match.module.empty() && ov.match.module != moduleName) continue;
            if (!ov.match.image.empty() && ov.match.image != imageName) continue;
            if (!ov.match.callsite.empty() && ov.match.callsite != callsiteKey) continue;
            if (!ov.match.targetPrefix.empty())
            {
                if (targetKey.rfind(ov.match.targetPrefix, 0) != 0) continue;
            }

            if (ov.set.hasThreshold) d.cfg.thresholdCount = ov.set.thresholdCount;
            if (ov.set.hasWindow) d.cfg.windowSec = ov.set.windowSec;
        }

        d.cfg.windowSec = std::max(1, d.cfg.windowSec);
        if (d.cfg.thresholdCount == 0)
        {
            d.cfg.thresholdCount = 1;
        }

        return d;
    }

private:
    static void parseRuleLevel(const Json::Value &levelsObj,
                               const char *name,
                               RuleLevel &out)
    {
        if (!levelsObj.isMember(name) || !levelsObj[name].isObject())
        {
            return;
        }

        const Json::Value &lv = levelsObj[name];

        if (lv.isMember("window_sec") && lv["window_sec"].isInt())
        {
            out.windowSec = std::max(1, lv["window_sec"].asInt());
        }

        if (lv.isMember("threshold_count") && lv["threshold_count"].isUInt())
        {
            out.thresholdCount = lv["threshold_count"].asUInt();
        }

        if (lv.isMember("severity_mode") && lv["severity_mode"].isString())
        {
            SeverityMode sm;
            if (parseSeverityMode(lv["severity_mode"].asString(), sm))
            {
                out.severityMode = sm;
            }
        }

        if (lv.isMember("severity_fixed") && lv["severity_fixed"].isInt())
        {
            out.severityFixed = lv["severity_fixed"].asInt();
        }

        if (lv.isMember("trust_effect") && lv["trust_effect"].isObject())
        {
            const Json::Value &te = lv["trust_effect"];

            if (te.isMember("immediate_suspect") && te["immediate_suspect"].isBool())
            {
                out.trust.immediateSuspect = te["immediate_suspect"].asBool();
            }

            if (te.isMember("score_add") && te["score_add"].isInt())
            {
                out.trust.scoreAdd = te["score_add"].asInt();
            }

            if (te.isMember("suspect_score") && te["suspect_score"].isInt())
            {
                out.trust.suspectScore = te["suspect_score"].asInt();
            }

            if (te.isMember("decay_sec") && te["decay_sec"].isInt())
            {
                out.trust.decaySec = te["decay_sec"].asInt();
            }

            if (te.isMember("recover_sec") && te["recover_sec"].isInt())
            {
                out.trust.recoverSec = te["recover_sec"].asInt();
            }
        }
    }

    std::string policyPath_;
    std::string aggLogPath_;

    mutable std::mutex mutex_;
    FileSig lastSeenSig_;
    bool loaded_ = false;
    unsigned long long version_ = 0;
    PolicyGlobal global_;
    std::unordered_map<std::string, Rule> rules_;
    std::vector<OverrideRule> overrides_;
};

struct Subject
{
    std::string module;
    std::string image;
    std::string callsite;
    std::string key;
};

static Subject extractSubject(const EVENT_ROOTKIT_VIOLATION &info)
{
    Subject s;

    // module: ModifierName (ASCII) first.
    s.module = safeCStr(info.ModifierName, sizeof(info.ModifierName));

    if (s.module.empty() && info.Originator.Type == introObjectTypeKmModule && info.Originator.Module.Valid)
    {
        s.module = narrowWcharAscii(info.Originator.Module.Name, ALERT_PATH_MAX_LEN);
    }

    const std::string desc(info.Description);

    if (s.module.empty())
    {
        s.module = extractQuotedValue(desc, "module='");
    }
    if (s.module.empty())
    {
        s.module = extractQuotedValue(desc, "originModule='");
    }
    if (s.module.empty())
    {
        s.module = "unknown";
    }

    // image name: Header.CurrentProcess first.
    s.image = safeCStr(info.Header.CurrentProcess.ImageName, sizeof(info.Header.CurrentProcess.ImageName));

    if (s.image.empty() && info.Originator.Type == introObjectTypeProcess)
    {
        s.image = safeCStr(info.Originator.Process.ImageName, sizeof(info.Originator.Process.ImageName));
    }

    if (s.image.empty() && info.Victim.Type == introObjectTypeProcess)
    {
        s.image = safeCStr(info.Victim.Process.ImageName, sizeof(info.Victim.Process.ImageName));
    }

    if (s.image.empty())
    {
        s.image = extractQuotedValue(desc, "proc='");
    }

    if (s.image.empty())
    {
        s.image = "unknown";
    }

    // callsite: prefer structured CPU context; fall back to legacy Description parsing.
    if (info.Header.CpuContext.Valid && 0 != info.Header.CpuContext.Rip)
    {
        s.callsite = qwordToHex(static_cast<std::uint64_t>(info.Header.CpuContext.Rip));
    }

    if (s.callsite.empty())
    {
        s.callsite = extractHexAfter(desc, "callerRip=");
    }

    if (s.callsite.empty())
    {
        s.callsite = extractHexAfter(desc, "current_rip=");
    }

    if (s.callsite.empty())
    {
        s.callsite = "unknown";
    }

    // subject key
    std::ostringstream key;
    key << "m=" << s.module << "|p=" << s.image;
    if (s.module == "unknown" || s.image == "unknown")
    {
        key << "|c=" << s.callsite;
    }
    s.key = key.str();

    return s;
}

static bool hasUnifiedEvidenceV1(const EVENT_ROOTKIT_VIOLATION &info)
{
    // Allow forward-compatible minor bumps within the same major version.
    return (info.Evidence.Version != 0) &&
           ((info.Evidence.Version & 0xffff0000u) == (ROOTKIT_EVIDENCE_VERSION & 0xffff0000u));
}

static std::string extractTargetKey(const std::string &ruleId, const EVENT_ROOTKIT_VIOLATION &info)
{
    const std::string desc(info.Description);
    const bool hasEvidence = hasUnifiedEvidenceV1(info);

    if (ruleId == "RK-ANCHOR" ||
        ruleId == "RK-ANCHOR-PERIODIC" ||
        ruleId == "RK-ANCHOR-EPT" ||
        ruleId == "RK-ANCHOR-MSR" ||
        ruleId == "RK-ANCHOR-CODE" ||
        ruleId == "RK-PROC-CV4-MODULES" ||
        ruleId == "RK-FS-CV5-PROC-ROOT" ||
        ruleId == "RK-NET-CV6-PROC-NET")
    {
        std::string anchor = safeCStr(info.RuleName, sizeof(info.RuleName));
        if (anchor.empty())
        {
            anchor = "unknown";
        }

        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidAnchor))
        {
            const std::uint64_t gva = static_cast<std::uint64_t>(info.Evidence.Anchor.ObjectGva);

            std::ostringstream oss;
            oss << "anchor=" << anchor;
            if (gva != 0)
            {
                oss << "|gva=" << qwordToHex(gva);
            }
            return oss.str();
        }

        std::ostringstream oss;
        oss << "anchor=" << anchor
            << "|old=" << qwordToHex(static_cast<std::uint64_t>(info.ChangeSummary.OldValue))
            << "|new=" << qwordToHex(static_cast<std::uint64_t>(info.ChangeSummary.NewValue));
        return oss.str();
    }

    if (ruleId == "RK-SYM-ENUM")
    {
        // Prefer structured: introcore writes the sensitive symbol name into RuleName.
        std::string sym = safeCStr(info.RuleName, sizeof(info.RuleName));

        // Backward-compatible fallback: older builds used a constant RuleName and embedded the symbol in Description.
        if (sym.empty() || sym == "sensitive_kallsyms_lookup")
        {
            sym = extractQuotedValue(desc, "sensitive symbol '");
        }

        if (sym.empty())
        {
            sym = "unknown";
        }
        return "sym=" + sym;
    }

    if (ruleId == "RK-PROC-HIDE" || ruleId == "RK-PROC-CV1-DESYNC")
    {
        const std::uint32_t pid = static_cast<std::uint32_t>(info.Victim.Process.Pid);
        std::uint64_t taskGva = static_cast<std::uint64_t>(info.ChangeSummary.OldValue);
        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidCrossView) && info.Evidence.CrossView.ScopeObject)
        {
            taskGva = static_cast<std::uint64_t>(info.Evidence.CrossView.ScopeObject);
        }

        std::ostringstream oss;
        oss << "pid=" << std::dec << pid;
        if (taskGva != 0)
        {
            oss << "|task=" << qwordToHex(taskGva);
        }
        return oss.str();
    }

    if (ruleId == "RK-MOD-HIDE")
    {
        std::string name = "unknown";
        if ((info.Victim.Type == introObjectTypeKmModule || info.Victim.Type == introObjectTypeUmModule) &&
            info.Victim.Module.Valid)
        {
            name = narrowWcharAscii(info.Victim.Module.Name, ALERT_PATH_MAX_LEN);
            if (name.empty())
            {
                name = "unknown";
            }
        }

        std::uint64_t coreBase = static_cast<std::uint64_t>(info.ChangeSummary.NewValue);
        const std::uint64_t modGva = static_cast<std::uint64_t>(info.ChangeSummary.OldValue);
        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidCrossView) && info.Evidence.CrossView.ScopeObject)
        {
            coreBase = static_cast<std::uint64_t>(info.Evidence.CrossView.ScopeObject);
        }

        std::ostringstream oss;
        oss << "name=" << name;
        if (coreBase != 0)
        {
            oss << "|core=" << qwordToHex(coreBase);
        }
        if (modGva != 0)
        {
            oss << "|mod=" << qwordToHex(modGva);
        }
        return oss.str();
    }

    if (ruleId == "RK-GHOST-VMA-PT")
    {
        const std::uint64_t start = static_cast<std::uint64_t>(info.ChangeSummary.OldValue);
        const std::uint64_t end = static_cast<std::uint64_t>(info.ChangeSummary.NewValue);

        std::ostringstream oss;
        oss << "range=" << qwordToHex(start) << "-" << qwordToHex(end);
        return oss.str();
    }

    if (ruleId == "RK-LSM-HOOK")
    {
        const std::uint64_t headIndex = static_cast<std::uint64_t>(info.ChangeSummary.OldValue);
        const std::uint64_t hookFn = static_cast<std::uint64_t>(info.ChangeSummary.NewValue);

        std::ostringstream oss;
        oss << "head=" << std::dec << headIndex << "|fn=" << qwordToHex(hookFn);
        return oss.str();
    }

    if (ruleId == "RK-PROC-FLAG-ODD")
    {
        const std::uint64_t suspiciousMask = static_cast<std::uint64_t>(info.ChangeSummary.OldValue);
        const std::uint64_t flags = static_cast<std::uint64_t>(info.ChangeSummary.NewValue);

        std::ostringstream oss;
        oss << "mask=0x" << std::hex << suspiciousMask << "|flags=0x" << std::hex << flags;
        return oss.str();
    }

    if (ruleId == "RK-SOCK-CV7")
    {
        const std::uint64_t pid = static_cast<std::uint64_t>(info.ChangeSummary.OldValue);
        std::uint64_t sock = static_cast<std::uint64_t>(info.ChangeSummary.NewValue);
        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidCrossView) && info.Evidence.CrossView.ScopeObject)
        {
            sock = static_cast<std::uint64_t>(info.Evidence.CrossView.ScopeObject);
        }

        std::ostringstream oss;
        oss << "sock=" << qwordToHex(sock) << "|pid=" << std::dec << pid;
        return oss.str();
    }

    if (ruleId == "RK-CRED-SHARE")
    {
        std::uint64_t cred = static_cast<std::uint64_t>(info.ChangeSummary.OldValue);
        const std::uint64_t root = static_cast<std::uint64_t>(info.ChangeSummary.NewValue);
        std::uint32_t pid1 = 0;
        std::uint32_t pid2 = 0;

        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidCrossView) && info.Evidence.CrossView.ScopeObject)
        {
            cred = static_cast<std::uint64_t>(info.Evidence.CrossView.ScopeObject);
        }

        if (info.Victim.Type == introObjectTypeProcess && info.Victim.Process.Valid)
        {
            pid1 = info.Victim.Process.Pid;
        }
        if (info.Originator.Type == introObjectTypeProcess && info.Originator.Process.Valid)
        {
            pid2 = info.Originator.Process.Pid;
        }

        if (pid2 != 0 && pid1 != 0 && pid2 < pid1)
        {
            std::swap(pid1, pid2);
        }

        std::ostringstream oss;
        oss << "cred=" << qwordToHex(cred)
            << "|pids=" << std::dec << pid1 << "," << std::dec << pid2
            << "|root=" << std::dec << root;
        return oss.str();
    }

    if (ruleId == "RK-CRED-TEMPLATE-ABUSE")
    {
        std::uint64_t initCred = static_cast<std::uint64_t>(info.ChangeSummary.OldValue);
        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidCrossView) && info.Evidence.CrossView.ScopeObject)
        {
            initCred = static_cast<std::uint64_t>(info.Evidence.CrossView.ScopeObject);
        }
        std::ostringstream oss;
        oss << "init_cred=" << qwordToHex(initCred);
        return oss.str();
    }

    if (ruleId == "RK-CRED-INTEGRITY" || ruleId == "RK-CRED-CV-NOCOMMIT")
    {
        std::uint32_t pid = 0;
        std::uint64_t task = 0;

        if (info.Victim.Type == introObjectTypeProcess && info.Victim.Process.Valid)
        {
            pid = info.Victim.Process.Pid;
            task = static_cast<std::uint64_t>(info.Victim.Process.Context);
        }

        if (0 == pid)
        {
            pid = info.Header.CurrentProcess.Pid;
            task = static_cast<std::uint64_t>(info.Header.CurrentProcess.Context);
        }

        std::ostringstream oss;
        oss << "pid=" << std::dec << pid;
        if (task != 0)
        {
            oss << "|task=" << qwordToHex(task);
        }
        return oss.str();
    }

    if (ruleId == "RK-NF-REGISTER" || ruleId == "RK-NF-UNREGISTER")
    {
        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidBehavior))
        {
            std::ostringstream oss;
            oss << "ops=0x" << std::hex << static_cast<unsigned long long>(info.Evidence.Behavior.Arg1);
            return oss.str();
        }

        std::ostringstream oss;
        oss << "ops=0x" << std::hex << static_cast<unsigned long long>(info.ChangeSummary.NewValue);
        return oss.str();
    }

    if (ruleId == "RK-FTRACE-REGISTER" || ruleId == "RK-FTRACE-UNREGISTER" ||
        ruleId == "RK-KPROBE-REGISTER" || ruleId == "RK-KPROBE-UNREGISTER" ||
        ruleId == "RK-KRETPROBE-REGISTER" || ruleId == "RK-KRETPROBE-UNREGISTER")
    {
        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidBehavior))
        {
            std::ostringstream oss;
            oss << "obj=0x" << std::hex << static_cast<unsigned long long>(info.Evidence.Behavior.Arg0);
            return oss.str();
        }

        std::ostringstream oss;
        oss << "obj=0x" << std::hex << static_cast<unsigned long long>(info.ChangeSummary.NewValue);
        return oss.str();
    }

    if (ruleId == "RK-TRACE-PATCH")
    {
        std::string victim = "unknown";
        if (info.Victim.Type == introObjectTypeKmModule && info.Victim.Module.Valid)
        {
            victim = narrowWcharAscii(info.Victim.Module.Name, ALERT_PATH_MAX_LEN);
            if (victim.empty())
            {
                victim = "unknown";
            }
        }

        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidBehavior))
        {
            std::ostringstream oss;
            oss << "victim=" << victim << "|addr=" << qwordToHex(static_cast<std::uint64_t>(info.Evidence.Behavior.Arg0));
            return oss.str();
        }

        std::ostringstream oss;
        oss << "victim=" << victim << "|addr=0x" << std::hex
            << static_cast<unsigned long long>(info.ChangeSummary.NewValue);
        return oss.str();
    }

    if (ruleId == "RK-INLINE-HOOK")
    {
        std::string anchor = safeCStr(info.RuleName, sizeof(info.RuleName));
        if (anchor.empty())
        {
            anchor = "unknown";
        }

        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidBehavior))
        {
            std::ostringstream oss;
            oss << "anchor=" << anchor << "|tgt=" << qwordToHex(static_cast<std::uint64_t>(info.Evidence.Behavior.Arg1));
            return oss.str();
        }

        std::ostringstream oss;
        oss << "anchor=" << anchor << "|tgt=0x" << std::hex
            << static_cast<unsigned long long>(info.ChangeSummary.NewValue);
        return oss.str();
    }

    if (ruleId == "RK-CRED-ESC")
    {
        std::uint64_t oldPacked = static_cast<std::uint64_t>(info.ChangeSummary.OldValue);
        std::uint64_t newPacked = static_cast<std::uint64_t>(info.ChangeSummary.NewValue);

        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidBehavior))
        {
            oldPacked = static_cast<std::uint64_t>(info.Evidence.Behavior.Arg2);
            newPacked = static_cast<std::uint64_t>(info.Evidence.Behavior.Arg3);
        }

        // Backward-compatible fallback: older builds stored old/new cred pointers in ChangeSummary.
        const bool looksLikeKernelPtr =
            ((oldPacked & 0xffff000000000000ull) == 0xffff000000000000ull) ||
            ((newPacked & 0xffff000000000000ull) == 0xffff000000000000ull);
        if (looksLikeKernelPtr)
        {
            return "nonroot->root";
        }

        const std::uint32_t oldUid  = static_cast<std::uint32_t>(oldPacked & 0xffffffffull);
        const std::uint32_t oldEuid = static_cast<std::uint32_t>((oldPacked >> 32) & 0xffffffffull);
        const std::uint32_t newUid  = static_cast<std::uint32_t>(newPacked & 0xffffffffull);
        const std::uint32_t newEuid = static_cast<std::uint32_t>((newPacked >> 32) & 0xffffffffull);

        std::ostringstream oss;
        oss << "uid=" << std::dec << oldUid << "->" << std::dec << newUid
            << "|euid=" << std::dec << oldEuid << "->" << std::dec << newEuid;
        return oss.str();
    }

    if (ruleId == "RK-BPF-SYSCALL")
    {
        if (hasEvidence && (info.Evidence.ValidFlags & rkEvidenceValidBehavior))
        {
            std::ostringstream oss;
            oss << "cmd=" << std::dec << static_cast<unsigned long long>(info.Evidence.Behavior.Arg0);
            return oss.str();
        }

        std::ostringstream oss;
        oss << "cmd=" << std::dec << static_cast<unsigned long long>(info.ChangeSummary.NewValue);
        return oss.str();
    }

    return "target=unknown";
}

static std::string makeAggKey(const std::string &ruleId,
                              const std::string &subjectKey,
                              const std::string &targetKey)
{
    // Use a simple concatenated key to avoid custom hash/eq.
    // Newline is safe since our key fragments never contain it.
    std::string out;
    out.reserve(ruleId.size() + subjectKey.size() + targetKey.size() + 2);
    out.append(ruleId);
    out.push_back('\n');
    out.append(subjectKey);
    out.push_back('\n');
    out.append(targetKey);
    return out;
}

static const char *trustUpdateEventForRuleId(const std::string &ruleId)
{
    // Only map rule IDs that currently don't update the introcore trust window directly.
    if (ruleId == "RK-INLINE-HOOK") return "inline_hook";
    if (ruleId == "RK-NF-REGISTER" || ruleId == "RK-NF-UNREGISTER") return "nf_hook";
    if (ruleId == "RK-TRACE-PATCH") return "trace_patch";
    if (ruleId == "RK-FTRACE-REGISTER" || ruleId == "RK-FTRACE-UNREGISTER" ||
        ruleId == "RK-KPROBE-REGISTER" || ruleId == "RK-KPROBE-UNREGISTER" ||
        ruleId == "RK-KRETPROBE-REGISTER" || ruleId == "RK-KRETPROBE-UNREGISTER") return "trace_reg";
    if (ruleId == "RK-BPF-SYSCALL") return "bpf";
    return nullptr;
}

static bool isTracingRuleId(const std::string &ruleId)
{
    return (ruleId == "RK-FTRACE-REGISTER" || ruleId == "RK-FTRACE-UNREGISTER" ||
            ruleId == "RK-KPROBE-REGISTER" || ruleId == "RK-KPROBE-UNREGISTER" ||
            ruleId == "RK-KRETPROBE-REGISTER" || ruleId == "RK-KRETPROBE-UNREGISTER");
}

static std::int64_t trustUpdateCooldownSec(const char *trustEvent)
{
    if (nullptr == trustEvent)
    {
        return 0;
    }

    // Default: avoid spamming introcore with repeated trust updates for high-impact categories.
    // (trace_patch is soft in introcore trust logic, but still does not benefit from high-frequency updates.)
    return 30;
}

struct AggEntry
{
    std::string ruleId;

    std::string subjectKey;
    std::string subjectModule;
    std::string subjectImage;
    std::string subjectCallsite;

    std::string targetKey;

    std::uint64_t modifierId = 0;
    std::uint32_t introModifierTrustRaw = 0;
    bool trustUpdateSent = false;

    PolicyLevel level = PolicyLevel::Normal;
    RuleClass cls = RuleClass::Soft;
    RuleLevel cfg;

    std::int64_t windowStartTs = 0;
    std::int64_t windowEndTs = 0;

    std::uint32_t count = 0;
    std::uint32_t maxSeverity = 0;

    std::uint32_t samplePid = 0;
    std::string sampleDesc;
};

struct AggState
{
    AggEntry entry;
    std::list<std::string>::iterator lruIt;
};

static std::string jsonEscape(std::string s)
{
    std::string out;
    out.reserve(s.size());
    for (char ch : s)
    {
        if (ch == '\\' || ch == '"')
        {
            out.push_back('\\');
        }
        if (ch == '\n')
        {
            out.append("\\n");
            continue;
        }
        if (ch == '\r')
        {
            out.append("\\r");
            continue;
        }
        out.push_back(ch);
    }
    return out;
}

} // namespace

struct RootkitBehaviorBaseline::Impl
{
    struct TrustUpdateCooldownKey
    {
        std::uint64_t modifierId = 0;
        std::string event;

        bool operator==(const TrustUpdateCooldownKey &other) const noexcept
        {
            return modifierId == other.modifierId && event == other.event;
        }
    };

    struct TrustUpdateCooldownKeyHash
    {
        std::size_t operator()(const TrustUpdateCooldownKey &k) const noexcept
        {
            const std::size_t h1 = std::hash<std::uint64_t>{}(k.modifierId);
            const std::size_t h2 = std::hash<std::string>{}(k.event);
            return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
        }
    };

    struct SoftScoreState
    {
        int score = 0;
        std::int64_t lastUpdateTs = 0; // last timestamp when decay was applied
        std::int64_t lastEventTs = 0;  // last timestamp when score was increased
    };

    struct SoftScoreResult
    {
        bool enabled = false;
        bool crossedSuspect = false;
        int score = 0;
        int threshold = 0;
        int add = 0;
    };

    Impl()
        : policy()
    {
        ensureDir(kPreferredPolicyDir);
        ensureDir(kLegacyBehaviorBaseDir);

        std::string envPolicyPath;
        const bool envSpecified = tryGetEnv(kEnvPolicyPath, envPolicyPath);
        const std::string policyPath = resolvePolicyPath();
        const FileSig sig = getFileSig(policyPath);

        const bool ok = policy.load();
        if (!ok)
        {
            if (!sig.valid && !envSpecified)
            {
                bdvmi::logger << bdvmi::INFO
                              << "BDINT [rootkit-behavior]: no policy file found at '"
                              << kDefaultPolicyPath << "' or '" << kLegacyPolicyPath
                              << "', behavior baseline disabled (set "
                              << kEnvPolicyPath << " or provide the default policy file)"
                              << std::flush;
            }
            else if (!sig.valid && envSpecified)
            {
                bdvmi::logger << bdvmi::WARNING
                              << "BDINT [rootkit-behavior]: policy file not found at '"
                              << policyPath << "' ("
                              << kEnvPolicyPath << " is set), behavior baseline disabled"
                              << std::flush;
            }
            else
            {
                bdvmi::logger << bdvmi::WARNING
                              << "BDINT [rootkit-behavior]: policy file present but failed to load at '"
                              << policyPath << "', behavior baseline disabled"
                              << std::flush;
            }
        }

        stop.store(false);

        // Start background flush thread regardless; it is lightweight and handles window expirations.
        flushThread = std::thread([this]() { this->flushLoop(); });
    }

    ~Impl()
    {
        stop.store(true);
        if (flushThread.joinable())
        {
            flushThread.join();
        }

        // Final flush & save.
        flushExpired(true);
    }

    static std::int64_t nowSec()
    {
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    SoftScoreResult updateSoftScore(std::uint64_t modifierId,
                                   const TrustEffect &te,
                                   std::int64_t nowTs)
    {
        SoftScoreResult out;

        if (modifierId == 0)
        {
            return out;
        }

        // Soft-score is enabled only when the policy specifies a meaningful threshold.
        if (te.suspectScore <= 0 || te.scoreAdd == 0)
        {
            return out;
        }

        out.enabled = true;
        out.threshold = te.suspectScore;
        out.add = te.scoreAdd;

        {
            std::lock_guard<std::mutex> lock(softScoreMutex);
            SoftScoreState &st = softScores[modifierId];

            // Optional: if the modifier stayed silent for long enough, reset its score.
            if (te.recoverSec > 0 && st.lastEventTs != 0 && nowTs > st.lastEventTs &&
                (nowTs - st.lastEventTs) >= te.recoverSec)
            {
                st.score = 0;
                st.lastUpdateTs = nowTs;
            }

            // Optional: apply linear decay (1 point per decay_sec).
            if (te.decaySec > 0)
            {
                if (st.lastUpdateTs == 0)
                {
                    st.lastUpdateTs = nowTs;
                }
                else if (nowTs > st.lastUpdateTs)
                {
                    const std::int64_t dt = nowTs - st.lastUpdateTs;
                    const std::int64_t steps = dt / std::max(1, te.decaySec);
                    if (steps > 0)
                    {
                        st.score = std::max(0, st.score - static_cast<int>(steps));
                        st.lastUpdateTs += steps * std::max(1, te.decaySec);
                    }
                }
            }

            const int prev = st.score;

            st.score += te.scoreAdd;
            if (st.score < 0)
            {
                st.score = 0;
            }
            if (st.score > 100000)
            {
                st.score = 100000;
            }

            st.lastEventTs = nowTs;
            if (st.lastUpdateTs == 0)
            {
                st.lastUpdateTs = nowTs;
            }

            out.score = st.score;
            out.crossedSuspect = (prev < te.suspectScore && st.score >= te.suspectScore);
        }

        return out;
    }

    bool maybeSendTrustUpdate(std::uint64_t modifierId,
                              const std::string &ruleId,
                              const RuleLevel &cfg,
                              TrustState introTrust,
                              const SoftScoreResult &softScore,
                              std::int64_t nowTs)
    {
        const char *trustEvent = trustUpdateEventForRuleId(ruleId);
        if (nullptr == trustEvent)
        {
            return false;
        }

        if (modifierId == 0 || nullptr == g_guestHandle)
        {
            return false;
        }

        if (introTrust == TrustState::Suspect)
        {
            return false;
        }

        const bool tracing = isTracingRuleId(ruleId);
        if (tracing && introTrust == TrustState::Benign)
        {
            return false;
        }

        if (0 == std::strcmp(trustEvent, "bpf"))
        {
            if (!(softScore.enabled && softScore.crossedSuspect) && !cfg.trust.immediateSuspect)
            {
                return false;
            }
        }

        bool sendTrustUpdate = true;
        const std::int64_t cooldownSec = trustUpdateCooldownSec(trustEvent);
        if (cooldownSec > 0)
        {
            const bool bypassCooldown = cfg.trust.immediateSuspect || softScore.crossedSuspect;

            std::lock_guard<std::mutex> lock(trustUpdateCooldownMutex);
            const TrustUpdateCooldownKey key{modifierId, trustEvent};
            auto it = trustUpdateLastSent.find(key);

            if (!bypassCooldown &&
                it != trustUpdateLastSent.end() &&
                nowTs > it->second &&
                (nowTs - it->second) < cooldownSec)
            {
                sendTrustUpdate = false;
            }
            else
            {
                trustUpdateLastSent[key] = nowTs;
            }
        }

        if (!sendTrustUpdate)
        {
            return false;
        }

        unsigned weight = cfg.trust.immediateSuspect ? 3u : 1u;
        if (softScore.crossedSuspect)
        {
            weight = std::max(3u, weight);
        }

        std::ostringstream cmd;
        cmd << "!rk_trust_update " << std::dec << modifierId << " " << trustEvent;
        if (weight != 1u)
        {
            cmd << " " << std::dec << weight;
        }
        g_guestHandle->submitIntrocoreCommand(cmd.str());
        return true;
    }

    void onEvent(const EVENT_ROOTKIT_VIOLATION &info, const std::string & /*eventUUID*/)
    {
        if (!policy.isLoaded())
        {
            return;
        }

        const std::string ruleId = safeCStr(info.RuleId, sizeof(info.RuleId));
        if (ruleId.empty())
        {
            return;
        }

        // Extract subject + target key (best-effort, lightweight).
        const Subject subject = extractSubject(info);
        const std::string targetKey = extractTargetKey(ruleId, info);

        const std::string aggKey = makeAggKey(ruleId, subject.key, targetKey);
        const std::int64_t nowTs = nowSec();
        const TrustState introTrust =
            trustStateFromIntrocoreModifierTrust(static_cast<std::uint32_t>(info.ModifierTrust));

        const std::uint64_t modId = static_cast<std::uint64_t>(info.ModifierId);

        // We may end up expiring a previous window for this key; handle it immediately outside the lock.
        std::vector<AggEntry> expired;
        bool trustUpdateNow = false;
        std::uint64_t trustUpdateModId = 0;
        std::uint32_t trustUpdateTrustRaw = 0;
        std::string trustUpdateRuleId;
        RuleLevel trustUpdateCfg;

        {
            std::lock_guard<std::mutex> lock(aggMutex);

            const std::size_t maxEntries = policy.maxEntries();
            auto it = agg.find(aggKey);
            if (agg.size() >= maxEntries && it == agg.end())
            {
                // Evict the least recently updated key to keep memory bounded.
                if (!aggLru.empty())
                {
                    auto lruLast = std::prev(aggLru.end());
                    const std::string victimKey = *lruLast;
                    aggLru.erase(lruLast);

                    auto itVictim = agg.find(victimKey);
                    if (itVictim != agg.end())
                    {
                        agg.erase(itVictim);
                        evictedKeys++;
                    }
                }
                else if (!agg.empty())
                {
                    // Fallback (should not happen): keep memory bounded even if LRU state is empty.
                    agg.erase(agg.begin());
                    evictedKeys++;
                }
            }

            it = agg.find(aggKey);
            if (it != agg.end())
            {
                if (nowTs >= it->second.entry.windowEndTs)
                {
                    expired.push_back(it->second.entry);
                    aggLru.erase(it->second.lruIt);
                    agg.erase(it);
                    it = agg.end();
                }
            }

            if (it == agg.end())
            {
                AggEntry e;
                e.ruleId = ruleId;
                e.subjectKey = subject.key;
                e.subjectModule = subject.module;
                e.subjectImage = subject.image;
                e.subjectCallsite = subject.callsite;
                e.targetKey = targetKey;
                e.modifierId = modId;
                e.introModifierTrustRaw = static_cast<std::uint32_t>(info.ModifierTrust);

                const BehaviorPolicy::Decision d =
                    policy.decide(ruleId, subject.module, subject.image, subject.callsite, targetKey, introTrust);
                if (!d.enabled)
                {
                    return;
                }

                e.level = d.level;
                e.cls = d.cls;
                e.cfg = d.cfg;
                e.windowStartTs = nowTs;
                e.windowEndTs = nowTs + std::max(1, d.cfg.windowSec);
                e.count = 0;
                e.maxSeverity = 0;
                e.samplePid = 0;
                e.sampleDesc.clear();

                aggLru.push_front(aggKey);
                AggState st;
                st.entry = std::move(e);
                st.lruIt = aggLru.begin();

                auto ins = agg.emplace(aggKey, std::move(st));
                it = ins.first;
            }

            // Touch LRU (most recently updated first).
            aggLru.splice(aggLru.begin(), aggLru, it->second.lruIt);

            AggEntry &cur = it->second.entry;
            cur.modifierId = std::max<std::uint64_t>(cur.modifierId, modId);
            cur.introModifierTrustRaw =
                std::max<std::uint32_t>(cur.introModifierTrustRaw, static_cast<std::uint32_t>(info.ModifierTrust));
            cur.count++;
            if (info.Severity >= cur.maxSeverity)
            {
                cur.maxSeverity = info.Severity;
                cur.sampleDesc = std::string(info.Description);
                cur.samplePid = info.Header.CurrentProcess.Pid;
            }
            else if (cur.sampleDesc.empty())
            {
                cur.sampleDesc = std::string(info.Description);
                cur.samplePid = info.Header.CurrentProcess.Pid;
            }

            if (!cur.trustUpdateSent && cur.count >= cur.cfg.thresholdCount)
            {
                const char *trustEvent = trustUpdateEventForRuleId(cur.ruleId);
                if (nullptr != trustEvent &&
                    0 != std::strcmp(trustEvent, "bpf") &&
                    cur.modifierId != 0 &&
                    nullptr != g_guestHandle)
                {
                    trustUpdateNow = true;
                    trustUpdateModId = cur.modifierId;
                    trustUpdateTrustRaw = cur.introModifierTrustRaw;
                    trustUpdateRuleId = cur.ruleId;
                    trustUpdateCfg = cur.cfg;
                    cur.trustUpdateSent = true;
                }
            }
        }

        if (!expired.empty())
        {
            std::lock_guard<std::mutex> lock(expiredMutex);
            for (auto &e : expired)
            {
                expiredQueue.emplace_back(std::move(e));
            }
        }

        if (trustUpdateNow)
        {
            SoftScoreResult none;
            const TrustState aggTrust = trustStateFromIntrocoreModifierTrust(trustUpdateTrustRaw);
            (void)maybeSendTrustUpdate(trustUpdateModId, trustUpdateRuleId, trustUpdateCfg, aggTrust, none, nowTs);
        }
    }

    void flushLoop()
    {
        while (!stop.load())
        {
            const int interval = std::max(1, policy.flushIntervalSec());
            std::this_thread::sleep_for(std::chrono::seconds(interval));

            // Allow dynamic policy loading/reloading without restarting the daemon.
            (void)policy.reloadIfChanged(false);

            flushExpired(false);
        }
    }

    void flushExpired(bool forceAll)
    {
        if (!policy.isLoaded())
        {
            return;
        }

        const std::int64_t nowTs = nowSec();
        std::vector<AggEntry> expired;

        {
            std::lock_guard<std::mutex> lock(aggMutex);

            if (forceAll)
            {
                for (auto &kv : agg)
                {
                    expired.push_back(kv.second.entry);
                }
                agg.clear();
                aggLru.clear();
            }
            else
            {
                for (auto it = agg.begin(); it != agg.end();)
                {
                    if (nowTs >= it->second.entry.windowEndTs)
                    {
                        expired.push_back(it->second.entry);
                        aggLru.erase(it->second.lruIt);
                        it = agg.erase(it);
                    }
                    else
                    {
                        ++it;
                    }
                }
            }
        }

        {
            std::lock_guard<std::mutex> lock(expiredMutex);
            for (auto &e : expiredQueue)
            {
                expired.emplace_back(std::move(e));
            }
            expiredQueue.clear();
        }

        if (!expired.empty())
        {
            handleExpired(expired, true);
        }
    }

    void handleExpired(const std::vector<AggEntry> &expired, bool windowEnded)
    {
        const std::int64_t nowTs = nowSec();
        const std::string aggLogPath = policy.aggLogPath();

        for (const AggEntry &e : expired)
        {
            // Ignore "early expired" entries unless they actually ended; early expirations happen only
            // when a new event arrives after the old window ended.
            if (!windowEnded && nowTs < e.windowEndTs)
            {
                continue;
            }

            if (e.count < e.cfg.thresholdCount)
            {
                continue;
            }

            const TrustState introTrust = trustStateFromIntrocoreModifierTrust(e.introModifierTrustRaw);

            const bool isTracingRule = isTracingRuleId(e.ruleId);

            std::uint32_t outSeverity = e.maxSeverity;
            if (e.cfg.severityMode == SeverityMode::Fixed)
            {
                outSeverity = static_cast<std::uint32_t>(std::max(0, e.cfg.severityFixed));
            }
            if (outSeverity > 100)
            {
                outSeverity = 100;
            }

            const SoftScoreResult softScore = updateSoftScore(e.modifierId, e.cfg.trust, nowTs);

            if (!e.trustUpdateSent)
            {
                (void)maybeSendTrustUpdate(e.modifierId, e.ruleId, e.cfg, introTrust, softScore, nowTs);
            }

            if (introTrust == TrustState::Benign && isTracingRule)
            {
                bdvmi::logger << bdvmi::INFO;
            }
            else
            {
                bdvmi::logger << bdvmi::WARNING;
            }

            bdvmi::logger << "BDINT [rootkit-behavior]: rule_id=" << e.ruleId
                          << " subject='" << e.subjectKey << "' target='" << e.targetKey << "'"
                          << " mod_id=" << std::dec << e.modifierId
                          << " window=" << std::dec << e.cfg.windowSec
                          << " count=" << e.count
                          << " max_sev=" << e.maxSeverity
                          << " out_sev=" << outSeverity
                          << " trust=" << trustStateToString(introTrust)
                          << (softScore.enabled
                                  ? (" soft_score=" + std::to_string(softScore.score) + "/" +
                                     std::to_string(softScore.threshold) +
                                     (softScore.crossedSuspect ? " soft_cross=1" : ""))
                                  : "")
                          << " sample='" << e.sampleDesc << "'"
                          << std::flush;

            if (!aggLogPath.empty())
            {
                // Ensure parent dir exists.
                const std::string dir = fs::path(aggLogPath).parent_path().string();
                if (!dir.empty())
                {
                    ensureDir(dir);
                }

                std::ofstream out(aggLogPath.c_str(), std::ios::out | std::ios::app);
	                if (out.is_open())
	                {
	                        out << "{"
	                            << "\"time\":\"" << isoTimeNow() << "\""
	                            << ",\"rule_id\":\"" << e.ruleId << "\""
	                            << ",\"modifier_id\":" << std::dec << e.modifierId
	                            << ",\"subject_module\":\"" << jsonEscape(e.subjectModule) << "\""
	                            << ",\"subject_image\":\"" << jsonEscape(e.subjectImage) << "\""
	                            << ",\"subject_callsite\":\"" << jsonEscape(e.subjectCallsite) << "\""
	                            << ",\"subject_key\":\"" << jsonEscape(e.subjectKey) << "\""
	                            << ",\"target\":\"" << jsonEscape(e.targetKey) << "\""
	                            << ",\"window_sec\":" << std::dec << e.cfg.windowSec
	                            << ",\"count\":" << e.count
	                            << ",\"max_severity\":" << e.maxSeverity
	                            << ",\"out_severity\":" << outSeverity
	                            << ",\"trust\":\"" << trustStateToString(introTrust) << "\""
	                            << (softScore.enabled ? (",\"soft_score\":" + std::to_string(softScore.score)) : "")
	                            << (softScore.enabled ? (",\"soft_score_th\":" + std::to_string(softScore.threshold)) : "")
	                            << (softScore.enabled && softScore.crossedSuspect ? ",\"soft_cross\":1" : "")
	                            << ",\"sample\":\"" << jsonEscape(e.sampleDesc) << "\""
	                            << "}\n";
                }
            }
        }
    }

    bool reloadPolicy()
    {
        return policy.reloadIfChanged(true);
    }

    void flushAllNow()
    {
        flushExpired(true);
    }

    void clear()
    {
        {
            std::lock_guard<std::mutex> lock(aggMutex);
            agg.clear();
            aggLru.clear();
            evictedKeys = 0;
        }

        {
            std::lock_guard<std::mutex> lock(expiredMutex);
            expiredQueue.clear();
        }

        {
            std::lock_guard<std::mutex> lock(softScoreMutex);
            softScores.clear();
        }

        {
            std::lock_guard<std::mutex> lock(trustUpdateCooldownMutex);
            trustUpdateLastSent.clear();
        }
    }

    RootkitBehaviorBaseline::Status getStatus()
    {
        RootkitBehaviorBaseline::Status st;
        st.policyLoaded = policy.isLoaded();
        st.policyVersion = policy.version();
        st.policyPath = policy.policyPath();
        st.aggLogPath = policy.aggLogPath();
        st.flushIntervalSec = policy.flushIntervalSec();
        st.maxEntries = policy.maxEntries();
        {
            std::lock_guard<std::mutex> lock(aggMutex);
            st.activeKeys = agg.size();
            st.evictedKeys = evictedKeys;
        }
        {
            std::lock_guard<std::mutex> lock(expiredMutex);
            st.pendingExpiredKeys = expiredQueue.size();
        }
        return st;
    }

    BehaviorPolicy policy;

    std::mutex aggMutex;
    std::unordered_map<std::string, AggState> agg;
    std::list<std::string> aggLru;
    unsigned long long evictedKeys = 0;

    std::mutex expiredMutex;
    std::vector<AggEntry> expiredQueue;

    std::mutex softScoreMutex;
    std::unordered_map<std::uint64_t, SoftScoreState> softScores;

    std::mutex trustUpdateCooldownMutex;
    std::unordered_map<TrustUpdateCooldownKey, std::int64_t, TrustUpdateCooldownKeyHash> trustUpdateLastSent;

    std::atomic<bool> stop;
    std::thread flushThread;
};

RootkitBehaviorBaseline &RootkitBehaviorBaseline::instance()
{
    static RootkitBehaviorBaseline inst;
    return inst;
}

RootkitBehaviorBaseline::RootkitBehaviorBaseline()
    : impl_(new Impl())
{
}

RootkitBehaviorBaseline::~RootkitBehaviorBaseline()
{
    delete impl_;
    impl_ = nullptr;
}

void RootkitBehaviorBaseline::onEvent(const EVENT_ROOTKIT_VIOLATION &info, const std::string &eventUUID)
{
    if (nullptr == impl_)
    {
        return;
    }

    impl_->onEvent(info, eventUUID);
}

bool RootkitBehaviorBaseline::reloadPolicy()
{
    if (nullptr == impl_)
    {
        return false;
    }

    return impl_->reloadPolicy();
}

void RootkitBehaviorBaseline::flushAllNow()
{
    if (nullptr == impl_)
    {
        return;
    }

    impl_->flushAllNow();
}

void RootkitBehaviorBaseline::clear()
{
    if (nullptr == impl_)
    {
        return;
    }

    impl_->clear();
}

RootkitBehaviorBaseline::Status RootkitBehaviorBaseline::getStatus() const
{
    if (nullptr == impl_)
    {
        return Status{};
    }

    return impl_->getStatus();
}
