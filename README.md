# 基于 HVMI 的 Linux Rootkit 监测与 EPT 优化代码分支

本分支 `feature/rootkit` 用于集中保存当前项目的代码改动快照，而不是保留上游仓库的原始说明文档。

## 分支定位

- 根目录保留的是基于 `HVMI` 主仓修改后的代码。
- `libbdvmi/` 目录收纳的是本项目实际改动过的 `libbdvmi` 相关文件快照，按原始相对路径组织，便于与上游仓库做对比和回放。
- `bddisasm` 仍保持为上游子模块，本项目没有对其做需要单独同步的功能性代码修改。

## 主要代码内容

本分支当前包含两部分核心改动：

1. `HVMI` 主体代码改动  
   主要集中在 `daemon/`、`include/public/`、`introcore/` 等目录，覆盖：
   - Linux Rootkit 事件建模与检测链路扩展
   - 基线、差分、合法演进与行为聚合逻辑
   - 交叉视图与可疑行为保留相关能力
   - 高频 EPT 场景下的优化与调试支撑

2. `libbdvmi` 配套改动  
   当前同步到 `libbdvmi/` 目录的是真实发生内容变更的文件，主要围绕：
   - 事件结构与事件管理接口扩展
   - `Xen/KVM` 事件管理链路补充
   - `xenvmevent_v7` 相关支持

## 目录说明

- `daemon/`：上层集成、策略控制、事件聚合与调试管理
- `include/public/`：对外事件结构与接口定义
- `introcore/`：Linux Rootkit 检测、基线演进、EPT 优化等核心逻辑
- `libbdvmi/`：本项目涉及的 `libbdvmi` 改动文件快照

## 与上游项目的关系

- 上游 `HVMI` / `libbdvmi` 提供虚拟机带外监测底座、内存访问接口、EPT 控制与基础事件链路。
- 本分支重点保存的是在该底座上完成的 Linux Rootkit 监测与运行时治理相关改动。
- 本分支不是上游仓库的整洁 fork 历史，而是当前项目阶段的代码同步分支。

## 未包含内容

以下内容不在本分支中维护：

- 论文正文、实验归档与答辩材料
- 面试准备文档
- 本地虚拟环境、来宾镜像与大体积临时产物
- 与项目无关的个人开发笔记

## 使用说明

如果你想查看本项目的主体实现，请优先关注：

- `daemon/src/introcoremanager.cpp`
- `daemon/src/rootkitbehavior.cpp`
- `introcore/src/guests/linux/lixrootkit.c`
- `introcore/src/guests/linux/lixrk_baseline.c`
- `introcore/src/guests/linux/lixrk_detector.c`
- `introcore/src/guests/linux/lixeptopt.c`

如果你想查看 `libbdvmi` 侧配套改动，请查看：

- `libbdvmi/include/bdvmi/eventhandler.h`
- `libbdvmi/include/bdvmi/eventmanager.h`
- `libbdvmi/src/xeneventmanager.cpp`
- `libbdvmi/src/xenvmevent_v7.h`
