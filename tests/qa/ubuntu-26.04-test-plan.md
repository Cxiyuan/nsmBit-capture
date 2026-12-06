# nsm-cap Ubuntu 26.04 真实验证用例（发版前）

| 项目 | 内容 |
|---|---|
| 文档版本 | v0.1（2026-12-06） |
| 状态 | **未执行**：等待用户提供 Ubuntu 26.04 self-hosted runner 或可远程执行的 26.04 环境；本文件只定义用例、预期与判定，不代表任何用例已通过 |
| 关联 | `产品文档/07-QA与发布方案.md` v0.1 第 1.3/6 节；`03-阶段验收.md` v1.13；`06-功能打磨与热加载.md` v1.6；`nsmBit-capture` main `5d57bca` |
| 所有者 | tester；执行必须在 Ubuntu 26.04 真实环境，禁止用 22.04/24.04 或 mock 结果冒充 |
| 前置 | 已构建 `nsm-cap_1.0.0_amd64.deb`（在 26.04 或用户提供的构建环境构建，不在本地构建）；已记录内核 `uname -r`、`ldd --version`、`dpkg -l nsm-cap` |

## 0. 执行约定

1. 每条用例记录：用例编号、开始/结束时间、命令原文、退出码、关键输出、产物路径、结论（通过/失败/未验证）。
2. 失败必须保留日志、pcapng/meta/stats、`journalctl`/`dmesg` 片段；不得删除证据后重跑掩盖。
3. 没有 root/sudo 时，涉及 XDP、veth、deb 安装的用例标 **未验证（缺权限）**，不得写“通过”。
4. 没有真实镜像口/真实引擎时，相关断言标 **未验证（缺环境）**；veth 合成结果只能写“veth 合成通过”。
5. 任何 P0/P1 失败立即停止发版，按 `AGENTS.md` 第 7 节提 issue；不在本文件里放宽判定。
6. 本文件中的“判定”是唯一通过标准；辅助观察（RSS、CPU、丢包）不能替代功能判定。

## 1. 安装 / 版本 / 卸载

| 编号 | 前置 | 步骤 | 预期 | 判定 | 环境要求 |
|---|---|---|---|---|---|
| 26.04-INS-01 | 干净 26.04 | `sudo dpkg -i nsm-cap_1.0.0_amd64.deb` | 安装成功，退出码 0，无未满足依赖 | 退出码 0 且 `dpkg -l nsm-cap` 显示 `1.0.0` | root/sudo；deb 已构建 |
| 26.04-INS-02 | 已安装 | `nsm-cap --version`、`nsm-capd --version` | 输出 `1.0.0`，组件名分别为 `nsm-cap`/`nsm-capd` | 两条命令退出码 0 且版本为 1.0.0 | 无 |
| 26.04-INS-03 | 已安装 | `nsmbit --version`、`nsmbit-probe --version` | 旧别名可用，显示名符合兼容约定（不冒充 `nsm-cap`） | 退出码 0；显示名与 `06` §命名规范一致 | 无 |
| 26.04-INS-04 | 已安装 | `ls -l /usr/bin/nsm-cap /usr/bin/nsm-capd /usr/bin/nsmbit /usr/bin/nsmbit-probe` | 二进制存在；别名指向/等价于 `nsm-cap` | 四个路径存在且可执行 | 无 |
| 26.04-INS-05 | 已安装 | `ls -l /etc/nsm-cap/nsm-cap.toml.example`、`ls -l /usr/share/doc/nsm-cap/` | 样例配置、LICENSE、NOTICE 存在 | 文件存在且非空；样例权限合理 | 无 |
| 26.04-INS-06 | 已安装 | 记录 `ldd /usr/bin/nsm-cap`、`ldd /usr/bin/nsm-capd` | 无 `not found`；实际依赖与 deb `control` 声明一致 | `ldd` 无 `not found`；多出/缺少依赖即失败 | 无 |
| 26.04-INS-07 | 已安装，已有用户 pcapng/配置 | `sudo dpkg -r nsm-cap` | 包内二进制/文档移除；用户 pcapng、`/etc/nsm-cap` 用户配置保留 | 二进制不存在；用户数据未删除 | root/sudo |
| 26.04-INS-08 | 已卸载 | 重新 `sudo dpkg -i` 同一 deb | 重装成功；用户配置未被覆盖 | 退出码 0；用户配置内容哈希不变 | root/sudo |
| 26.04-INS-09 | 可回滚 | 保留旧版本 deb，执行 `sudo dpkg -i` 回退 | 回退成功，版本号回退 | `nsm-cap --version` 显示旧版本 | root/sudo；旧 deb |

## 2. 启动 / 停止 / 重启 / 退出

| 编号 | 前置 | 步骤 | 预期 | 判定 | 环境要求 |
|---|---|---|---|---|---|
| 26.04-LIF-01 | veth 已创建 | `sudo nsm-cap capture --iface <veth> --output /tmp/qa-lif.pcapng --duration 10` | 正常启动；10 秒后自动退出；生成 pcapng/meta/stats | 退出码 0；pcapng/meta/stats 存在；meta `exit_reason=duration` 或文档定义值 | root/sudo；veth |
| 26.04-LIF-02 | 同 LIF-01 | 前台运行时发送 `SIGINT` | 优雅收尾；pcapng flush/close；meta 最终化 | 退出码 0；meta `end_time_utc` 非空；无残留 XDP/promisc | root/sudo；veth |
| 26.04-LIF-03 | 同 LIF-01 | 前台运行时发送 `SIGTERM` | 同 LIF-02 | 同 LIF-02 | root/sudo；veth |
| 26.04-LIF-04 | veth | `sudo nsm-capd --config <cfg> --socket /tmp/qa/nsm-capd.sock --run-dir /tmp/qa --worker /usr/bin/nsm-cap` | daemon 启动并监听 Unix socket；目录 0700、socket 0600 | 进程存活；`stat` 权限正确；无 TCP 监听 | root/sudo |
| 26.04-LIF-05 | daemon 已启动 | `POST /nsm-cap/v1/capture/start` | 200，状态 running，worker_pid 有效 | 响应 200；worker 持续存活 ≥5 秒；会话文件生成 | root/sudo；veth |
| 26.04-LIF-06 | 运行中 | `POST /nsm-cap/v1/capture/stop` | 200，状态 idle；旧会话收尾 | pcapng/meta/stats 完整；状态 idle | root/sudo；veth |
| 26.04-LIF-07 | 运行中 | `POST /nsm-cap/v1/capture/restart` | 200；旧会话先收尾，新会话新文件 | 旧文件保留且 finished；新 session_id 不同；无覆盖 | root/sudo；veth |
| 26.04-LIF-08 | idle | 再次 `stop` | 409 `state_conflict`，不崩溃 | HTTP 409；daemon 仍可用 | 无 |
| 26.04-LIF-09 | 运行中 | 两次并发 `start` | 恰好一个 200、一个 409 | 状态 running；只有一个 worker | root/sudo；veth |
| 26.04-LIF-10 | daemon 运行中 | `SIGTERM` daemon | daemon 先优雅停 worker，再退出；socket/PID 清理 | 无残留进程；socket/PID 不存在 | root/sudo |

## 3. 抓包与 pcapng 校验

| 编号 | 前置 | 步骤 | 预期 | 判定 | 环境要求 |
|---|---|---|---|---|---|
| 26.04-CAP-01 | veth | 通过 veth 注入 100 个带编号 UDP 包 | 100 个包全部进入 pcapng，顺序一致 | `tcpdump -r`/独立解析计数=100；编号顺序一致 | root/sudo；veth |
| 26.04-CAP-02 | veth | 抓包同时从对端收包 | XDP_PASS 不吞包 | 对端收到 100/100 | root/sudo；veth |
| 26.04-CAP-03 | veth，MTU 9000 | 注入约 9000 字节帧 | 完整捕获，不截断/崩溃 | pcapng 中帧长约 9000；进程不崩溃 | root/sudo；veth MTU 9000 |
| 26.04-CAP-04 | veth | 注入 802.1Q VLAN 帧 | VLAN 标签保留 | pcapng 中可解析 VLAN tag | root/sudo；veth |
| 26.04-CAP-05 | pcapng 已生成 | `tcpdump -r /tmp/qa.pcapng`、`capinfos /tmp/qa.pcapng`（如安装） | 文件可被标准工具读取 | 命令退出码 0；包数/时间戳合理 | 无 |
| 26.04-CAP-06 | 有真实镜像口 | `sudo nsm-cap capture --iface <mirror> --output /tmp/qa-real.pcapng --duration 30` | 真实镜像流量进入 pcapng | 能看到镜像口实际流量；无错误 | root/sudo；**真实镜像口** |
| 26.04-CAP-07 | 真实网卡 | 在真实网卡上开启 promisc，抓外部目的 MAC 帧 | 默认 promisc 生效；退出后 flags 恢复 | 抓到外部帧；退出后 promisc=off | root/sudo；**真实网卡** |
| 26.04-CAP-08 | 真实网卡 | `--no-promisc` 抓外部目的 MAC 帧 | 不冒充抓到；启动行真实报告 promisc=off | 启动行与 `/sys/class/net/<if>/flags` 一致 | root/sudo；**真实网卡** |

## 4. 管理 API / Socket 权限

| 编号 | 前置 | 步骤 | 预期 | 判定 | 环境要求 |
|---|---|---|---|---|---|
| 26.04-API-01 | daemon 已启动 | `stat -c '%a' /tmp/qa`、`stat -c '%a' /tmp/qa/nsm-capd.sock` | 目录 0700、socket 0600 | 权限精确匹配 | root/sudo |
| 26.04-API-02 | 同 API-01 | `ss -xl` 或 `/proc/net/unix` 检查 | 仅 Unix socket；无 TCP listener | 无 TCP LISTEN；Unix socket 存在 | root/sudo |
| 26.04-API-03 | 同 API-01 | 非授权用户 `setpriv --reuid=65534 ...` 连接 socket | 连接被拒绝（EACCES） | 非授权用户不能连接 | root/sudo |
| 26.04-API-04 | 同 API-01 | `GET /nsm-cap/v1/status`、`/version` | 200；字段完整（state/worker_pid/session/last_error） | JSON 字段存在且类型正确 | root/sudo |
| 26.04-API-05 | 同 API-01 | `GET /nsm-cap/v1/config` | 200，`application/toml`，内容与文件一致 | 内容逐字节一致 | root/sudo |
| 26.04-API-06 | 同 API-01 | `PUT /nsm-cap/v1/config` 写入合法配置 | 200；文件 0600；原子替换；无 `.partial.*` 残留 | 内容一致、权限 0600、无残留 | root/sudo |
| 26.04-API-07 | 运行中 | `PUT` 非法 TOML / 非法值 | 400 `invalid_config`；文件与运行时保持旧配置 | 文件哈希不变；抓包不中断 | root/sudo；veth |
| 26.04-API-08 | 运行中 | `PUT` 仅需重启字段（如 snaplen） | 422 `restart_required`，`details.restart_required` 含字段名 | 422；旧会话仍用旧值；重启后新值生效 | root/sudo；veth |
| 26.04-API-09 | 运行中 | 并发 16 个 `GET status` + 8 个 `reload` | 全部 200；无 5xx；会话不变 | 全部 200；worker/session 不变 | root/sudo；veth |
| 26.04-API-10 | daemon 已启动 | 超长请求头（>64 KiB）/ 超过 2 MiB 的 body | 400 JSON 错误；daemon 不崩溃 | HTTP 400；daemon 仍可 `status` | root/sudo |
| 26.04-API-11 | 运行中 | `SIGKILL` worker | 状态 failed + last_error；不自动重启 | 状态 failed；无新 worker 自动出现 | root/sudo；veth |
| 26.04-API-12 | failed | 显式 `start` | 200；新 worker/新会话 | 新 worker_pid；会话文件新 | root/sudo；veth |

## 5. 热加载 / 配置编辑

| 编号 | 前置 | 步骤 | 预期 | 判定 | 环境要求 |
|---|---|---|---|---|---|
| 26.04-HOT-01 | 运行中，用户态 filter | `PUT` 修改 filter（如 `port=40000` → `port=40001`） | 200；`applied` 含 `filter`；worker/session 不变 | 旧端口帧不再写入，新端口帧写入 | root/sudo；veth |
| 26.04-HOT-02 | 运行中 | 修改 `stats_interval` / `duration` / `max_file_size` / `reserve_size` | 200；`applied` 含对应字段 | 行为按新值变化；抓包不中断 | root/sudo；veth |
| 26.04-HOT-03 | 运行中 | 非法 hot 更新（如 `proto=sctp`） | 400；旧 filter 继续生效 | 文件不变；旧规则仍匹配 | root/sudo；veth |
| 26.04-HOT-04 | 运行中 | 修改 `iface` / `output` / `snaplen` / `ring_buffer` / `[veth.engine]` | 422 `restart_required`，字段名准确 | 422；重启后生效 | root/sudo；veth |
| 26.04-HOT-05 | 运行中，veth symmetric | 修改 nets/ports/protos、`non_ip`、`parse_failure`、`archive_filter` | 200；XDP maps 全成或全不成 | 旧规则不残留半套；抓包不中断 | root/sudo；veth + 合成引擎口 |
| 26.04-HOT-06 | 运行中 | 持续流量下 reload/stop | 在文档超时内返回；超时后不静默生效 | 响应与请求一一对应；陈旧响应不污染下一次 | root/sudo；veth + 灌流工具 |
| 26.04-HOT-07 | 运行中 | 配置路径为 symlink 时 `PUT` | 400；不跟随、不覆盖 symlink | symlink 保留；目标文件不变 | root/sudo |
| 26.04-HOT-08 | 运行中 | 多口配置 live reload | 422 `restart_required:["multi_port"]` | 端口列表变更必须重启 | root/sudo；多 veth |

## 6. 多口 / 每口产物

| 编号 | 前置 | 步骤 | 预期 | 判定 | 环境要求 |
|---|---|---|---|---|---|
| 26.04-MP-01 | 两个 veth | 用 `[[capture]]` 两端口启动 | 200；`multi_port=true`；两个 port 条目 | 每个 port 有独立 iface/output/meta/stats | root/sudo；2 veth |
| 26.04-MP-02 | 同 MP-01 | 每个口注入不同 UDP 端口流量 | 每口只归档自己的匹配帧 | 每口 pcapng 只含本口帧；计数正确 | root/sudo；2 veth |
| 26.04-MP-03 | 同 MP-01 | `stop` 多口会话 | 200；每口 pcapng/meta/stats 收尾 | 每口 meta finished；stop 事件齐全 | root/sudo；2 veth |
| 26.04-MP-04 | daemon idle | 配置重复 output/stats/iface | 400 `invalid_config`，具体原因 | 400；无 worker；文件不变 | root/sudo |
| 26.04-MP-05 | daemon idle | 配置 4×64MB 或 2×128MB（>192MB） | 400，指出 aggregate ring/192MB | 400；无 worker | root/sudo |
| 26.04-MP-06 | 三个 veth | 3×64MB 启动 | 200；启动成功 | 三份产物；RSS <512 MiB | root/sudo；3 veth |
| 26.04-MP-07 | 单口故障 | 一个口 iface 不存在/挂载失败 | 只该口失败；其他口继续 | 失败口 exit 4；其他口数据完整 | root/sudo；多 veth |

## 7. 过滤增强 / 旧别名

| 编号 | 前置 | 步骤 | 预期 | 判定 | 环境要求 |
|---|---|---|---|---|---|
| 26.04-FLT-01 | 前台/veth | `--filter 'ip=10.0.0.0/8'` | 仅匹配 CIDR 内流量 | 命中/不命中符合预期 | root/sudo；veth |
| 26.04-FLT-02 | 前台/veth | `--filter 'port=8000-8080'` | 含端点范围匹配 | 7999/8081 不命中；8000/8080 命中 | root/sudo；veth |
| 26.04-FLT-03 | 前台/veth | `--filter 'port=80\|443\|8000-8080'` | 多值 OR 叠加范围 | 列表内命中，列表外不命中 | root/sudo；veth |
| 26.04-FLT-04 | 前台/veth | `--filter '!src_ip=10.0.0.0/8'` | 否定整个字段谓词 | 10/8 源不命中，其他命中 | root/sudo；veth |
| 26.04-FLT-05 | 前台 | 旧语法 `proto=tcp,ip=...,port=80` | 语义不变 | 与旧版本行为一致 | root/sudo；veth |
| 26.04-FLT-06 | 前台 | 非法 filter（空、`port=0`、`port=65536`、`90-80`、`/33`、`!`、`(port=80)`） | 退出码 2，明确报错 | 每条都拒绝，不静默忽略 | 无 |
| 26.04-ALS-01 | 已安装 | `nsmbit capture --iface <veth> --output /tmp/qa-alias.pcapng` | 旧别名可用；输出路径精确 | 文件存在；行为与 `nsm-cap` 一致 | root/sudo；veth |
| 26.04-ALS-02 | 已安装 | `nsmbit-probe --version` / 自检 | 可用且不伪装主名称 | 退出码 0；显示名符合约定 | 无 |

## 8. veth 双副本 / 流对称 / 时间戳（合成）

| 编号 | 前置 | 步骤 | 预期 | 判定 | 环境要求 |
|---|---|---|---|---|---|
| 26.04-VETH-01 | veth + 两个引擎口 | 配置 `[veth.engine]` 两个引擎 | 每个引擎收到同一帧的双副本 | 两引擎计数一致 | root/sudo；veth |
| 26.04-VETH-02 | 同 VETH-01 | 双向 TCP/UDP 流量 | 对称过滤：两个方向规则一致 | 正/反方向命中一致 | root/sudo；veth |
| 26.04-VETH-03 | 同 VETH-01 | 检查 pcapng 时间戳与 meta | T0/T1 语义正确；时间戳单调合理 | meta 字段与文档一致；无倒序异常 | root/sudo；veth |
| 26.04-VETH-04 | 引擎口被删除 | 运行中删除一个引擎 veth | 不崩溃；错误明确；另一引擎继续 | 明确错误/隔离；不静默丢全部 | root/sudo；veth |
| 26.04-VETH-05 | 真实 Zeek/Suricata 可用 | 对接真实引擎 | 真实引擎收到并解析流量 | 真实引擎侧可见数据 | root/sudo；**真实引擎** |

## 9. 资源 / 磁盘 / 并发 / 失败路径

| 编号 | 前置 | 步骤 | 预期 | 判定 | 环境要求 |
|---|---|---|---|---|---|
| 26.04-RES-01 | 64MB ring | 运行 60 秒并采样 `VmRSS` | RSS <512 MiB | 峰值 <512 MiB | root/sudo；veth |
| 26.04-RES-02 | 128MB ring | 启动并采样 | RSS <512 MiB；不崩溃 | 峰值 <512 MiB | root/sudo；veth |
| 26.04-RES-03 | 8 次 start/stop | 每次采样 worker fd/线程/RSS | fd/线程不随会话增长；RSS 平稳 | 无单调增长；无残留 worker | root/sudo；veth |
| 26.04-RES-04 | 小 tmpfs（如 4–16 MiB） | `reserve_size=0` 抓包直到 ENOSPC | 干净停止；meta `disk_full`/`error`；已有数据可读 | 不丢已写数据；不无限重试 | root/sudo；tmpfs |
| 26.04-RES-05 | 停止时 ring 有 backlog | 持续流量下 stop | 计 `shutdown_drops`；总数守恒 | captured + drops = 发送数 | root/sudo；veth + 灌流 |
| 26.04-RES-06 | 无扩展名 output | daemon 连续两次 start | 每次生成唯一 `foo.<id>` 文件集 | 不覆盖、不冲突 | root/sudo；veth |
| 26.04-ERR-01 | 不存在的 iface | `start` | 503 `worker_unavailable`；last_error 说明 iface 不存在 | 无文件、无 worker | root/sudo |
| 26.04-ERR-02 | output 目录不存在 | `start` | 503；错误指出目录不存在 | 不创建目录、不留半文件 | root/sudo |
| 26.04-ERR-03 | 同一 iface 已被另一个 capture 占用 | `start` | 503；提示 `already attached` 和 `xdp off` | 原 capture 不受影响 | root/sudo；veth |
| 26.04-ERR-04 | worker 崩溃 | `SIGKILL` worker | failed + last_error；不自动重启；可显式恢复 | 状态/错误/恢复均正确 | root/sudo；veth |
| 26.04-ERR-05 | 写盘失败 | 输出盘满/只读/rename 失败 | 明确错误；`.partial` 可恢复或停止；不静默成功 | 退出码/meta 与错误一致 | root/sudo；小 tmpfs |

## 10. 记录模板

```text
用例编号:
执行时间:
主机/内核/glibc:
是否 root/镜像口/真实引擎:
命令:
退出码:
关键输出:
产物路径:
结论: 通过 / 失败 / 未验证（缺权限/缺环境）
失败摘要（如失败）:
证据链接（日志、pcapng、meta、stats、截图）:
```

## 11. 本轮状态

- 全部 26.04 用例: **未执行**（缺 Ubuntu 26.04 runner/远程环境）。
- 云端 QA（GitHub Actions）与本文件独立；云端通过不等于 26.04 通过。
- 没有 26.04 结果前，不得对外声明“已支持 Ubuntu 26.04”“已通过 26.04”“可发版”。
