<!-- Repository-specific guidance for AI coding agents -->
# Copilot instructions — HVMI / introcore

Short, actionable notes to help an AI coding agent work productively in this repository.

**Overview**
- This repository builds `libintrocore` (C library) and provides an example integration `daemon/` (HVMID).
- Public headers: `include/public/` — changes here affect consumers and the generated SDK.
- Core implementation: `introcore/` (C, C11). The build is orchestrated by the root `CMakeLists.txt`.

**Essential build flows**
- Linux (recommended):
  ```bash
  # Debug build
  cmake -B_build -DCMAKE_BUILD_TYPE=Debug
  cd _build
  make introcore      # build just the library
  make                # build everything (exceptions/cami require python3)
  ```
- Package SDK:
  ```bash
  cmake -B_build
  cd _build
  make package        # produces hvmi.<version>.<build>.<changeset>.zip under tmp/
  ```
- Windows: use Visual Studio and `build.cmd` (CMake is not used for Windows builds).

**Important CMake targets & automation**
- `exceptions` — Python-driven; builds `exceptions.bin` (see `exceptions/` and `CMakeLists.txt`).
- `cami` — Python-driven; builds `intro_live_update.bin` from `cami/`.
- `doxy`, `tidy`, `tags`, `package` — helper targets defined in `CMakeLists.txt`.
- `make introcore` builds only `libintrocore` if you need a fast iteration cycle.

**Project-specific conventions**
- Strict compiler flags and `C_STANDARD 11`. Expect and fix many warnings; CI treats many warnings as errors.
- Public API changes must go into `include/public/` and be reflected in packaging.
- Build metadata (version/build number/changeset) is generated from Git via `project-meta-info.in`. For non-git snapshots set `HVMI_BUILDNUMBER`.
- Machine-specific overrides can be placed in `build-config/<hostname>.cmake` and will be included automatically.

**Integration notes**
- `bddisasm/` is a submodule and is built as part of the main build (referenced in `CMakeLists.txt`).
- After `make install`, `daemon` reads config from `${CMAKE_INSTALL_PREFIX}/etc/hvmid` (see `daemon/settings.json.in` and `daemon/policies/default.json`).
- The build generates `introcore.pc` (pkg-config) at install time; consumers should use it for linking.

**Practical examples an agent might suggest or implement**
- To add a new exported symbol: add header to `include/public/`, update `introcore/` implementation, run `cmake -B_build && cd _build && make introcore`.
- To regenerate exceptions or CAMI blobs (requires Python 3): `cmake -B_build && cd _build && make exceptions cami`.

**Checks and tooling**
- Static analysis: `make tidy` (requires `clang-tidy`).
- Doxygen: `make doxy` builds API docs.

If anything is unclear or you need more examples (e.g. where to add a new public header or how to modify a specific CMake option), tell me which area to expand.
