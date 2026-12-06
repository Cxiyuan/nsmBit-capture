# nsm-cap Ubuntu 26.04 发布/安装验证流水线（deb）

| 项目 | 内容 |
|---|---|
| 文档版本 | v0.8（2026-12-06） |
| 状态 | **build/content/cleanup 已通过，测试断言 meta schema 类型修复后待重跑**：run 47671510545 已进入 veth 前台抓包，失败于测试把字符串 `"1"` 当整数 1；已修复。26.04 仍未验证通过 |
| 所有者 | tester |
| 关联 | PR #38（已合并到 main `0ea2cff`）；本修复走新的 CI PR；`产品文档/07-QA与发布方案.md` v0.2 第 1.3/2.1/3/6 节；`产品文档/04-决策记录.md` D-064/D-066；`tests/qa/ubuntu-26.04-test-plan.md` |
| 工作流 | `.github/workflows/release.yml`，名称 `Release validation (Ubuntu 26.04)` |
| 运行环境 | `runs-on: [self-hosted, linux, x64, ubuntu-26.04]`；Ubuntu 26.04 amd64；Linux >= 5.18；root 或 passwordless sudo；veth/netns/XDP |
| 触发 | **仅 `workflow_dispatch`**；不使用 `pull_request`；不使用 secrets；不对 fork PR 开放 |

## 0. 执行状态声明

- runner `nsm-cap-2604` 已部署并 online（Ubuntu 26.04.1、内核 7.0.0-44、用户 `runner` 在 sudo 组）。
- 首次 run **47653708165** 在 Preflight 失败，实际错误是 `sudo: interactive authentication is required`；不是 cargo/rustc/clang 等构建工具缺失。
- 修复方向：Preflight 只检查 base 工具和实际需要的 sudo 命令；构建工具在 `apt-get install` 之后单独 “Verify build tools” 检查。
- 26.04 仍未验证通过；不得写“已支持 Ubuntu 26.04”“已在 26.04 验证通过”“deb 已验证可用”。

## 0.1 首次执行记录

- run 47653708165（main `0ea2cff`）
- 失败步骤：Preflight
- 关键日志：`sudo: interactive authentication is required`
- 根因：runner 用户 `runner` 在 sudo 组，但 sudo 需要密码；workflow 无法交互输入密码。runner 在 sudo 组不等于 passwordless sudo。
- 修复后仍需重跑完整 release workflow；不能跳过 Preflight 或弱化权限检查。

## 0.2 修复后重跑记录

- run 47655669997（branch `ci/release-preflight-order`，workflow `075ed61`）
- Preflight 仍失败，关键日志：`passwordless sudo is required for apt-get; got: sudo: interactive authentication is required`
- 说明：工作流已把 Preflight 改为实际探测 `apt-get`/`python3`/`chown`，并已把构建工具检查移到 `apt-get install` 之后；当前阻塞是 runner 的 sudo 策略，不是工具顺序。
- 需要的环境修复（在 26.04 runner 上由管理员执行）：
  ```bash
  # 例：只授权 workflow 实际使用的命令；隔离 runner 也可用 NOPASSWD: ALL
  echo 'runner ALL=(ALL) NOPASSWD: /usr/bin/apt-get, /usr/bin/python3, /usr/bin/chown' \
    | sudo tee /etc/sudoers.d/nsm-cap-release
  sudo chmod 0440 /etc/sudoers.d/nsm-cap-release
  sudo visudo -c
  sudo -u runner sudo -n apt-get --version   # 应返回 0
  ```
- 配置后重新触发；若 `apt-get install` 后 `rustc < 1.87`，Verify build tools 会明确失败，仍需开发/产品决定依赖策略。

## 0.3 NOPASSWD 配置后的 26.04 run

- run 47667178839（PR #46，head `0c35b36`）：
  - Preflight、安装依赖、Verify build tools、deb 构建、deb 内容校验、`dpkg -i` 均通过；
  - 失败在测试脚本：`nsm-cap status is 'install ok installed', expected 'install ok installed 1.0.0'`。
  - 根因：`package_status()` 只查 `${Status}`，调用方却传入带版本的期望值；已新增 `${Status} ${Version}` 查询/断言，保留硬断言。
- run 47668512620（head `ee216b5`）：
  - checkout 失败：`could not open directory 'tests/e2e/__pycache__/': Permission denied`。
  - 根因：root 运行 Python harness 时在 workspace 写入 root-owned `tests/e2e/__pycache__`，下一次 runner checkout 无法清理。
  - 修复：checkout 前清理 self-hosted workspace；Python harness 设置 `sys.dont_write_bytecode = True`。不修改产品代码。
- 修复后重跑完整 release workflow，结果以最终 run 为准。

## 0.4 stale package 失败与清理修复

- run 47669208938（head `b0c5319`）：
  - Clean workspace、checkout、Preflight、安装依赖、Verify build tools、deb 构建、deb 内容校验全部通过；
  - runtime 步骤失败：`nsm-cap is already installed; the self-hosted runner must be clean before a release validation run`。
  - 根因：上一次 run 47667178839 在 `package_status` 断言处失败，而该断言在 `try/finally` 之前，导致失败后没有执行 `cleanup_installed_package`，runner 上遗留已安装的 `nsm-cap`。
  - 修复：
    1. `run_suite` 把 `dpkg -i`、版本/文件/ldd 检查和拓扑测试全部放进 `try/finally`，任何安装后失败都会 purge；
    2. release workflow 在 runtime 前增加 stale package 清理：若 `nsm-cap` 仍注册，先 `apt-get purge -y`，再硬断言已清除。
- 修复后重跑完整 release workflow；仍不得用跳过/弱化断言来绕过遗留包。

## 0.5 meta schema 类型断言修复

- run 47671510545（head `c5cf792`）：
  - Clean workspace、checkout、Preflight、依赖安装、Verify build tools、deb 构建、内容校验、stale package 清理、`dpkg -i` 均通过；
  - 前台 veth 抓包已启动；测试在 meta 校验处失败：`meta schema_version is not 1`。
  - 根因：产品 `SCHEMA_VERSION` 是字符串 `"1"`（`src/stage1/mod.rs`），测试错误地按整数 `1` 断言。
  - 修复：测试改为断言字符串 `"1"`；保留硬断言，不弱化。
- 修复后重跑；结果以最终 run 为准。

## 1. 前置条件

| 项目 | 要求 | 不满足时 |
|---|---|---|
| OS | Ubuntu 26.04 amd64（`/etc/os-release` 的 `ID=ubuntu`、`VERSION_ID="26.04"`） | 预检直接失败，不降级到 22.04/24.04 |
| 内核 | Linux >= 5.18（XDP 基线） | 预检失败 |
| 权限 | root 或 **passwordless sudo**（至少覆盖 `apt-get`、`python3`、`chown`）；仅在 sudo 组但 sudo 需要密码会失败 | 预检失败并提示配置 NOPASSWD 或 root；不跳过 veth/XDP/deb 用例 |
| 网络接口 | 可创建 veth/netns，XDP 可挂载 | 抓包用例失败，workflow 红 |
| 包源 | 可 `apt-get update` 安装 `debhelper/build-essential/cargo/rustc/clang/libc6-dev`，可访问 crates.io（`--locked`） | 构建失败，workflow 红 |
| Base 工具 | Preflight 只要求 `curl`、`tar`、`git`、`python3`；构建工具由 `apt-get install` 安装后在 “Verify build tools” 检查 | 预检/安装失败 |
| 磁盘 | 能容纳源码、Cargo target、deb、pcapng 和日志 | 构建/抓包失败，不伪装成功 |
| 包状态 | runner 上 `nsm-cap` 未安装（`install ok installed` 会拒绝运行） | 先清理 runner；不得在已安装状态上假装“新装验证” |
| 构建方式 | **只在 GitHub Actions 构建**；本地零构建、零测试、零镜像 | 违反三条铁律 |

## 2. 触发方式（当前不要触发）

26.04 runner 注册且用户确认后，才允许手动触发：

```bash
gh workflow run "Release validation (Ubuntu 26.04)" \
  --repo Cxiyuan/nsmBit-capture \
  --ref main
```

说明：

- 只使用 `workflow_dispatch`；不绑定 `pull_request`，避免不可信代码跑在特权 self-hosted runner 上。
- 不使用 secrets；需要写权限的动作一律不做。
- 未注册 runner 时不要运行：job 会一直排队，且不会产生任何验证证据。

### 2.1 CI 安全硬化

- `actions/checkout` 固定到 commit SHA `11d5960a326750d5838078e36cf38b85af677262`（v4）。
- `actions/upload-artifact` 固定到 commit SHA `ea165f8d65b6e75b540449e92b4886f43607fa02`（v4）；`upload-e2e-artifacts` 复合 action 同步固定。
- release workflow 和 `upload-e2e-artifacts` 兼容“runner 已是 root、没有 sudo”：root 时不调用 sudo；非 root 时使用 sudo，sudo 缺失或失败即红，不绕过权限检查。

## 3. 工作流步骤与命令

### 3.1 预检

```bash
. /etc/os-release
test "$ID" = ubuntu
test "$VERSION_ID" = 26.04
uname -r                     # >= 5.18
if [ "$(id -u)" -ne 0 ]; then
  sudo -n apt-get --version   # 实际需要的 passwordless sudo
  sudo -n python3 --version
  sudo -n chown --version
fi
command -v curl tar git python3
```

判定：任一不满足立即退出非零，不允许“继续但不验证”。`sudo -n` 失败时明确提示配置 NOPASSWD 或让 runner 以 root 运行；runner 仅在 sudo 组但 sudo 要密码，视为不满足。

### 3.2 安装构建依赖（按 PR #38 的 `debian/control`）

```bash
if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi
$SUDO apt-get update
$SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  debhelper build-essential cargo rustc clang libc6-dev \
  iproute2 procps tcpdump python3
```

说明：cargo/rustc/clang/dpkg-buildpackage/gcc/make/dh/debhelper 等构建工具**不在 Preflight 检查**，它们由本步骤安装，随后由 3.2.1 验证。

### 3.2.1 验证构建工具

```bash
for tool in rustc cargo clang dpkg-buildpackage dpkg-checkbuilddeps \
  dpkg-deb dpkg-query gcc make dh ip python3 ss sysctl tcpdump ldd; do
  command -v "$tool"
done
rustc --version
cargo --version
clang --version
dpkg-query -W -f='${Version}' rustc
dpkg-query -W -f='${Version}' cargo
dpkg-query -W -f='${Version}' clang
dpkg-query -W -f='${Version}' debhelper
```

判定：

- 上述命令和包必须存在；缺失即红。
- `rustc`/`cargo` 的 dpkg 版本必须 `>= 1.87`，`clang >= 14`。
- 如果 Ubuntu 26.04 发行版 Rust 低于 1.87，明确失败并报“26.04 包源 rustc 不满足 Build-Depends”；**不能**用 rustup/手工绕过 `Build-Depends`，也不能把 `dpkg-checkbuilddeps` 的失败说成工具缺失。

### 3.3 构建 deb

```bash
build_root="$RUNNER_TEMP/nsm-cap-release/build"
mkdir -p "$build_root/nsm-cap-1.0.0"
git archive HEAD | tar -x -C "$build_root/nsm-cap-1.0.0"
cd "$build_root/nsm-cap-1.0.0"
test -x debian/rules
dpkg-checkbuilddeps
dpkg-buildpackage -b -us -uc
test -s "$build_root/nsm-cap_1.0.0_amd64.deb"
```

判定：

- `dpkg-checkbuilddeps` 退出码 0。
- `dpkg-buildpackage` 退出码 0；产物必须是 `nsm-cap_1.0.0_amd64.deb`。
- 生成 SHA256 并 `sha256sum -c` 通过。
- 不使用 `-d`/`--force-builddeps` 等跳过依赖检查的参数。

### 3.4 校验 deb 元数据与内容

```bash
dpkg-deb -I nsm-cap_1.0.0_amd64.deb
dpkg-deb -c nsm-cap_1.0.0_amd64.deb
dpkg-deb -f nsm-cap_1.0.0_amd64.deb Package        # nsm-cap
dpkg-deb -f nsm-cap_1.0.0_amd64.deb Version        # 1.0.0
dpkg-deb -f nsm-cap_1.0.0_amd64.deb Architecture   # amd64
dpkg-deb -f nsm-cap_1.0.0_amd64.deb Depends
dpkg-deb --ctrl-tarfile nsm-cap_1.0.0_amd64.deb | tar -xO ./conffiles
```

判定：

- `Package=nsm-cap`、`Version=1.0.0`、`Architecture=amd64`。
- `Depends` 含 `libc6`；默认 feature 不应出现 `libelf`/`zlib`/`libclang`。
- 核心文件清单必须精确等于：
  ```text
  /usr/bin/nsm-cap
  /usr/bin/nsm-capd
  /usr/bin/nsmbit
  /usr/bin/nsmbit-probe
  /etc/nsm-cap/nsm-cap.toml.example
  /usr/share/doc/nsm-cap/README
  /usr/share/doc/nsm-cap/USAGE
  /usr/share/doc/nsm-cap/LICENSE
  /usr/share/doc/nsm-cap/NOTICE
  /usr/share/doc/nsm-cap/copyright
  /usr/share/doc/nsm-cap/changelog.gz
  ```
- `/usr/share/doc/nsm-cap/LICENSES/` **必须存在**，且精确包含
  `Apache-2.0.txt`、`BSD-2-Clause.txt`、`LGPL-2.1-only.txt`、`MIT.txt` 四个文件，
  非空、0644、无多余条目；缺失或多余条目即红。license clarity 提交后该目录是发布包的一部分，不能再用“可选”校验假绿。
- `DEBIAN/conffiles` 必须包含 `/etc/nsm-cap/nsm-cap.toml.example`：`dpkg -r` 保留该 conffile，只有 `dpkg --purge` 删除。
- 不允许出现其他未声明的文件；不允许 `preinst/postinst/prerm/postrm`；不安装 systemd unit/init 脚本；不自动启动服务。
- `nsmbit` 是 `nsm-cap` 的兼容别名/包装；`nsmbit-probe` 保留原 stage-0 探针（D-066 选择 A），不改成 `nsm-cap`。

### 3.5 安装、版本与文件

```bash
sudo dpkg -i nsm-cap_1.0.0_amd64.deb
dpkg-query -W -f='${Status} ${Version}' nsm-cap   # install ok installed 1.0.0
nsm-cap --version        # nsm-cap 1.0.0
nsm-capd --version       # nsm-capd 1.0.0
nsmbit --version         # nsmbit 1.0.0（弃用别名）
nsmbit-probe --version   # nsmbit-probe 1.0.0（stage-0 探针）
```

判定：

- `dpkg -i` 退出码 0，无未满足依赖。
- 四个二进制存在且可执行；不 setuid；路径/权限与包清单一致。
- `/etc/nsm-cap/nsm-cap.toml.example` 非空；文档 `README/USAGE/LICENSE/NOTICE`、`copyright`、`changelog.gz` 存在且非空。
- `ldd` 对四个二进制均无 `not found`。
- 运行时 `Depends` 与 deb 声明一致，至少 `libc6`。

### 3.6 veth/netns 最小抓包冒烟（前台）

```bash
# 由测试脚本创建 veth 对 + netns，MTU 9000
sudo nsm-cap capture \
  --iface <host-veth> \
  --output <artifacts>/foreground.pcapng \
  --duration 8 \
  --snaplen 1600 \
  --reserve-size 0 \
  --filter 'proto=udp,port=49999'

# 从 netns 对端注入 50 个带序号 UDP 包
ip netns exec <ns> python3 tests/e2e/net_helper.py send-udp \
  --src 10.200.0.2 --dst 10.200.0.1 --port 49999 --count 50 --payload-len 64
```

判定：

- 启动行包含 `backend=` 和 `mode=`；进程按 duration 正常退出，退出码 0。
- `foreground.pcapng` 存在且 0600；`.meta.json` 存在且 0600。
- 独立 pcapng 解析：1 个 Ethernet IDB，snaplen=1600；恰好 50 个 EPB；目的端口 49999；UDP payload 序号为 0..49；未被 snaplen 截断。
- `tcpdump -nn -t -q -r` 能读取且解码 50 个包，无 truncated/corrupt/invalid 警告。
- meta `status=finished`、`tool_version=1.0.0`、`interface=<host-veth>`、`stats.packets=50`、`exit_reason=duration`、`end_time_utc` 非空。
- 退出后 XDP 不再挂在 veth 上；promisc 已恢复。

说明：这是 **veth 合成**结果，不等于真实镜像口、真实网卡或 1G/10G 验证。

### 3.7 nsm-capd 与本地 API

```bash
sudo nsm-capd \
  --config <artifacts>/daemon/nsm-cap.toml \
  --socket <artifacts>/daemon/run/nsm-capd.sock \
  --run-dir <artifacts>/daemon/run \
  --worker /usr/bin/nsm-cap

curl -s --unix-socket <sock> http://localhost/nsm-cap/v1/status
curl -s --unix-socket <sock> http://localhost/nsm-cap/v1/version
curl -s --unix-socket <sock> -X POST http://localhost/nsm-cap/v1/capture/start
curl -s --unix-socket <sock> -X POST http://localhost/nsm-cap/v1/capture/stop
```

判定：

- `nsm-capd` 启动后 `run-dir` 权限 0700、socket 0600 且为 Unix socket；`ss -ltnp` 中没有该 daemon 的 TCP listener。
- `GET /status` 200，`state=idle`，`version=1.0.0`，`daemon_pid` 与实际进程一致。
- `GET /version` 200，`component=nsm-capd`，`version=1.0.0`。
- `POST /capture/start` 200，`state=running`，`worker_pid>0`，`session_id` 非空；session 输出/meta 路径在 artifacts 目录下。
- 注入 25 个 UDP 包后 `GET /status` 仍为 running，`session_id` 不变。
- `POST /capture/stop` 200，`state=idle`；session pcapng/meta 为 0600；pcapng 恰好 25 个包且 payload 序号正确；meta `status=finished`。
- 再次 `POST /capture/stop` 返回 409，JSON `error.code=state_conflict`，daemon 不崩溃。
- `SIGTERM` daemon 后退出码 0，socket 和 PID 文件被移除。

### 3.8 卸载 / 重装 / 清理

```bash
# 先在 /etc/nsm-cap 放一个不属于包的文件（测试脚本用唯一文件名）
sudo dpkg -r nsm-cap
test ! -e /usr/bin/nsm-cap
test -e /etc/nsm-cap/nsm-cap.toml.example      # conffile 保留
test -e /etc/nsm-cap/qa-user-keep-<pid>.toml
sudo dpkg -i nsm-cap_1.0.0_amd64.deb
sudo dpkg --purge nsm-cap
test ! -e /etc/nsm-cap/nsm-cap.toml.example    # 只有 purge 删除 conffile
test -e /etc/nsm-cap/qa-user-keep-<pid>.toml
```

判定：

- `dpkg -r` 后包状态必须为 `deinstall ok config-files`；包内二进制/文档移除；`/etc/nsm-cap/nsm-cap.toml.example` 作为 conffile **保留**且 0644；非包用户文件保留且哈希不变。
- 重装后状态 `install ok installed 1.0.0`；二进制和 conffile 样例恢复；非包用户文件仍保留且哈希不变。
- `dpkg --purge` 后包不再注册，conffile 样例删除；非包用户文件仍保留（测试结束由脚本删除）。
- 不使用 `--force-*` 跳过依赖或掩盖删除失败。

## 4. 用例与判定矩阵

| 编号 | 用例 | 关键判定 | 证据 |
|---|---|---|---|
| 26.04-REL-01 | 预检 OS/内核/权限/工具 | `ID=ubuntu`、`VERSION_ID=26.04`、kernel >=5.18、root/sudo、工具齐全 | workflow 日志 |
| 26.04-REL-02 | 26.04 源码树构建 deb | `dpkg-checkbuilddeps` + `dpkg-buildpackage` 退出 0，产物 `nsm-cap_1.0.0_amd64.deb` | `dpkg-checkbuilddeps.log`、`dpkg-buildpackage.log` |
| 26.04-REL-03 | deb 元数据/依赖 | Package/Version/Architecture 精确；Depends 含 libc6，不含 libelf/zlib/libclang | `dpkg-deb-info.txt` |
| 26.04-REL-04 | deb 内容/无服务脚本 | 核心文件清单精确匹配；`LICENSES/` 必须存在且精确包含四个已知第三方全文；conffiles 含 `/etc/nsm-cap/nsm-cap.toml.example`；无 preinst/postinst/prerm/postrm/systemd | `dpkg-deb-contents.txt`、`dpkg-conffiles.txt` |
| 26.04-REL-05 | 安装/版本 | `dpkg -i` 0；状态 `install ok installed 1.0.0` | `dpkg-install.log`、`versions.txt` |
| 26.04-REL-06 | 四个二进制/别名 | `nsm-cap`/`nsm-capd`/`nsmbit`/`nsmbit-probe` 的 `--version` 显示名和版本正确 | `versions.log` |
| 26.04-REL-07 | 文件权限/无 setuid | 二进制 0755、文档 0644、无 setuid、无 service | 脚本日志 |
| 26.04-REL-08 | 动态库 | `ldd` 无 `not found`；声明依赖一致 | `ldd.log` |
| 26.04-REL-09 | veth 前台抓包 | 50 个 UDP 包全部进入 pcapng，序号 0..49，meta finished | `foreground.pcapng`、`foreground.meta.json`、`foreground-capture.log` |
| 26.04-REL-10 | pcapng 独立读取 | `tcpdump` 解码 50 包，无损坏警告 | `tcpdump-foreground.log` |
| 26.04-REL-11 | daemon socket 权限 | run-dir 0700、socket 0600、无 TCP listener | `daemon/nsm-capd.log` |
| 26.04-REL-12 | API status/version | 200；state/version/component 正确 | `daemon/status-idle.json`、`daemon/version-api.json` |
| 26.04-REL-13 | API start/stop + 抓包 | start 200/running；stop 200/idle；25 包 pcapng/meta 正确 | `daemon/status-running.json`、`daemon/status-stopped.json`、daemon pcapng/meta |
| 26.04-REL-14 | 重复 stop | 409 `state_conflict`，daemon 仍可用 | 脚本日志 |
| 26.04-REL-15 | daemon SIGTERM | 退出码 0，socket/PID 清理 | `daemon/nsm-capd.log` |
| 26.04-REL-16 | 卸载保留 conffile/用户文件 | `dpkg -r` 后状态 `config-files`；conffile 样例保留；非包文件哈希不变 | `dpkg-remove.log`、`uninstall-reinstall-summary.txt` |
| 26.04-REL-17 | 重装/清理 | 重装恢复二进制和 conffile；`dpkg --purge` 删除 conffile，非包用户文件保留 | `dpkg-reinstall.log`、`dpkg-purge.log` |
| 26.04-REL-18 | 产物上传 | deb、SHA256、日志、pcapng/meta 作为 Actions artifact 可下载 | workflow run artifacts |

## 5. 明确不测项（本轮）

| 项目 | 原因 | 口径 |
|---|---|---|
| 真实镜像口 / 真实网卡 promisc 负向 | 无真实硬件入口 | 未验证；veth 结果只写“veth 合成” |
| 1G/10G 线速与丢包 | 无真实流量发生器/镜像口 | 不承诺线速；不写“已达 1G/10G” |
| 真实 Zeek/Suricata 引擎对接 | 无真实引擎容器/主机 | 未验证；不写“已对接” |
| 物理机/ESXi/真实 KVM/云主机 | 无实机入口 | 未验证 |
| 多口 / 热加载 / 配置编辑全矩阵 | 已由云端 QA（`qa_cloud.py`）覆盖；本流水线只做最小发布冒烟 | 云端通过不等于 26.04 通过；26.04 多口/热加载仍需 `ubuntu-26.04-test-plan.md` 全量执行 |
| 从旧版本升级 | 1.0.0 是首个发布版本，无旧 deb | 仅验证卸载/重装；升级路径不适用 |
| GPG 签名 | 未提供密钥/放行方式 | 默认未签名；Release 需注明 |
| systemd/服务自启动 | 包明确不安装服务 | 反向断言：不得出现 unit/启动脚本 |

## 6. 失败处理

1. 任一命令/断言失败，workflow 立即红；不使用 `continue-on-error`、`|| true`、`set +e`、`skip`、`xfail` 或无上限重试。
2. 证据不删除、不改宽权限；pcapng/meta/JSON/日志保持 0600，由上传 action 只改 owner、不改 mode。
3. 按 `AGENTS.md` 第 7 节提 issue，附：CI run、失败步骤、日志、`file:line`（如适用）、复现步骤、期望 vs 实际、影响、修复后验收标准。
4. 根因在 26.04 环境（如发行版 Rust < 1.87、XDP/veth 受限）时，停止并升级产品经理；不得用降级依赖、跳过用例或换 22.04/24.04 冒充通过。
5. 失败 run 也上传已产生的 evidence，便于定位；但失败结论不得被“有 artifact”掩盖。

## 7. 证据与产物

workflow run 的 artifacts：

- `nsm-cap-deb-ubuntu-26.04`
  - `nsm-cap_1.0.0_amd64.deb`
  - `nsm-cap_1.0.0_amd64.deb.sha256`
- `release-ubuntu-26.04`
  - `dpkg-checkbuilddeps.log`、`dpkg-buildpackage.log`
  - `dpkg-deb-info.txt`、`dpkg-deb-contents.txt`
  - `dpkg-install.log`、`dpkg-remove.log`、`dpkg-reinstall.log`、`dpkg-purge.log`
  - `versions.txt`、`versions.log`、`ldd.log`
  - `foreground.pcapng`、`foreground.meta.json`、`foreground-capture.log`
  - `tcpdump-foreground.log`
  - `daemon/nsm-capd.log`、`daemon/status-*.json`、daemon session pcapng/meta
  - `summary.txt`（PASS/FAIL 与失败摘要）
  - `release-runtime.log`

## 8. 与既有 26.04 用例的关系

- `tests/qa/ubuntu-26.04-test-plan.md` 是完整的 26.04 手工/实机矩阵（INS/LIF/CAP/API/HOT/MP/FLT/VETH/RES/ERR）。
- 本流水线是**可自动化的发布/安装子集**：deb 构建、安装、版本、最小 veth 抓包、daemon/API 生命周期、卸载/重装。
- 本流水线通过**不等于** `ubuntu-26.04-test-plan.md` 全部通过；完整矩阵仍需在 26.04 环境逐条执行并记录。
- 两者都不得用 22.04/24.04 的云端结果冒充 26.04 结果。

## 9. 当前结论

- 26.04 发布/安装验证：**修复后待重跑**。
- run 47667178839 已证明 deb 构建、内容校验和安装通过；run 47668512620 暴露的是测试脚本/self-hosted workspace 清理问题，均已修复，尚未完成最终绿色 run。
- 在最终 release run 全绿前，不得对外声明“已支持 Ubuntu 26.04”“deb 已验证”“可发布”。

## 10. 变更记录

| 版本 | 日期 | 变更 |
|---|---|---|
| v0.1 | 2026-12-06 | 初稿：新增 26.04 deb 构建/安装/抓包/API/卸载验证流水线用例；明确仅在 `workflow_dispatch` + self-hosted `ubuntu-26.04` 运行；记录“未执行（缺 runner）”与不测项 |
| v0.2 | 2026-12-06 | 修正 conffile 语义：`/etc/nsm-cap/nsm-cap.toml.example` 由 debhelper 注册为 conffile，`dpkg -r` 保留、只有 `dpkg --purge` 删除；workflow 增加 conffiles 包内容检查；脚本/文档同步；LICENSES 检查对齐开发最新四个文件 |
| v0.3 | 2026-12-06 | 首次 dispatch/tag 前硬化：`LICENSES/` 改为强制存在并精确四个文件，缺失即红；`actions/checkout`/`actions/upload-artifact` 固定 commit SHA；release workflow 与 `upload-e2e-artifacts` 兼容 root/无 sudo，非 root 权限失败仍红 |
| v0.4 | 2026-12-06 | 首次 26.04 run 47653708165 因 sudo 需要密码失败后修正执行顺序：Preflight 只检查 OS/内核/passwordless sudo/curl/tar/git/python3；构建工具在 apt-get install 后由独立 “Verify build tools” 检查；记录 sudo 组不等于 passwordless sudo，需 NOPASSWD 或 root |
| v0.5 | 2026-12-06 | 修复后 run 47655669997 仍在 Preflight 失败：`passwordless sudo is required for apt-get`；补记 sudoers NOPASSWD 配置示例和验证命令；明确当前阻塞为 runner sudo 策略，构建工具顺序已修复但尚未进入构建 |
| v0.6 | 2026-12-06 | NOPASSWD 配置后 run 47667178839 通过构建/内容校验/安装，失败于测试脚本 `${Status}` vs `${Status} ${Version}` 断言；新增 status+version 查询/断言。run 47668512620 因 root-owned `__pycache__` 导致 checkout 失败；增加 self-hosted workspace 清理和 `sys.dont_write_bytecode`，不修改产品 |
| v0.7 | 2026-12-06 | run 47669208938 通过 build/content/verify，但上一次失败遗留已安装包导致 runtime “already installed”；把安装及后续检查移入 `try/finally`，确保失败后 purge；workflow 在 runtime 前清理 stale `nsm-cap` 包 |
| v0.8 | 2026-12-06 | run 47671510545 已通过 build/content/cleanup/install 并进入 veth 抓包，失败于测试把字符串 `SCHEMA_VERSION="1"` 当整数 1；修正 meta schema_version 断言 |
