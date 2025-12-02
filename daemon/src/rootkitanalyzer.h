// hvmi/daemon/src/rootkitanalyzer.h
#pragma once

#include <string>
#include <introcore.h>   // 里边有 EVENT_ROOTKIT_VIOLATION / ROOTKIT_EVENT_TYPE

class RootkitAnalyzer
{
public:
    static void analyze(const EVENT_ROOTKIT_VIOLATION &info,
                        const std::string &eventUUID);
};
