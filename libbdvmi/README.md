# libbdvmi 改动快照

该目录不是完整的 `libbdvmi` 仓库，而是本项目实际改动过的文件快照。

保留这些文件的目的有两个：

- 便于在同一分支中集中查看 `HVMI` 主仓改动和 `libbdvmi` 配套改动
- 便于后续与上游 `bitdefender/libbdvmi` 做逐文件对比

当前同步的真实改动文件包括：

- `examples/hookguest.cpp`
- `include/bdvmi/eventhandler.h`
- `include/bdvmi/eventmanager.h`
- `libbdvmi.pc`
- `src/Makefile.am`
- `src/kvmeventmanager.cpp`
- `src/xeneventmanager.cpp`
- `src/xeneventmanager.h`
- `src/xenvmevent_v7.h`

这些文件主要对应事件结构扩展、事件管理器改造以及 `xenvmevent_v7` 支持补充。
