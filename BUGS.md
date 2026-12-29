# BUGS.md — FreeProxy-sub 全项目逐行复审问题登记

- 来源：2026-12-28 全项目逐行复审（10 个线程，覆盖约 3.1 万行源码，基线 main 3d2ba698）、修复后复审（10 个线程，新发现 99 条）、2026-12-29 复审（10 个线程，新发现 133 条）及 2026-12-29 第二轮复审（10 个线程，新发现 80 条，基线 main 7ad0afb6）。
- 统计：共 691 条（高 26 / 中 186 / 低 479），其中第一轮 294 条、修复后复审 99 条、12-29 复审 133 条、12-29 第二轮复审 80 条、12-29 第三轮复审 108 条、12-29 第四轮复审 110 条。
- 状态：前 393 条已修复并合并到 main（PR #7 18d876f、#8 0c71d65、#9 eca72a3、#10 e07a0a0、#11 752d54b、#12 894f596）；12-29 复审 133 条已修复并直接推送到 main（7e925b10、d5e1a9ec、0c49d1f1、4fd22c8e、92bd4313、29ca2e9f、7ad0afb6、a1108c89）；12-29 第二轮复审 80 条已全部修复并推送到 main（d4f65478、433fddde、08e35c33、d3310a05、96562ab8、d38e4f27、423503f6、8ae2bb1a）；12-29 第三轮复审 108 条已全部修复并推送到 main（5c28f96f、25dd7b2e、fe9d6476、7e129e0f、62534f6b、2e855815、e7423352）；12-29 第四轮复审 110 条已全部修复并推送到 main（67c4fd9b）。
- 明细报告：Captain artifacts reports/FREE-3.md ~ FREE-12.md（第一轮）、FREE-24.md ~ FREE-33.md（修复后复审）、FREE-35.md ~ FREE-44.md（12-29 复审）、FREE-45.md ~ FREE-54.md（12-29 第二轮复审）、FREE-55.md ~ FREE-64.md（12-29 第三轮复审）、FREE-65.md ~ FREE-74.md（12-29 第四轮复审）。

| 编号 | 级别 | 位置 | 问题 | 状态 |
| :--- | :---: | :--- | :--- | :---: |
| FREE-3-01 | 高 | `scripts/main_v2.py:1405-1424`（核心 1407-1414、1423-1424） | `extract_nodes_from_text` 的 base64 解包循环破坏 Clash YAML，Clash YAML 订阅解析为 0 节点 | 已修复 |
| FREE-3-02 | 高 | `scripts/main_v2.py:1646-1663`；关联 `.github/workflows/update.yml:160-175`（prepare 无 `gh release download airport-pool`）、`.github/workflows/airport.yml:180-212`（只 | 仓库内冻结的 `subscribes.txt` 遮蔽 Release，update 流水线二级机场订阅永不刷新 | 已修复 |
| FREE-3-03 | 中 | `scripts/main_v2.py:823-825`（`_query_dict`）、`:911`（vless）、`:1007`（trojan）、`:1092`（hysteria2）、`:1157`（tuic）、`:1187`（anytls） | `/?` 形式 URI 的首个 query 参数被解析成 `?key`，TLS/Reality/SNI/insecure/mport 丢失 | 已修复 |
| FREE-3-04 | 中 | `scripts/main_v2.py:527-566` | `_is_safe_public_url` SSRF 守卫缺陷：代理环境变量下 DNS 失败放行、CGNAT 放行、非法端口抛异常 | 已修复 |
| FREE-3-05 | 中 | `scripts/main_v2.py:940-1002`（949、960、964、966、970、978-999） | `parse_vmess`：`net=http` 无 transport、`verify_cert` 反转、`tls` 大小写敏感、非数字 port/aid 抛错 | 已修复 |
| FREE-3-06 | 中 | `scripts/main_v2.py:569-602`（`http_get`）、`:1638,1679-1734,1737-1770`（`fetch_raw_nodes`） | `fetch_raw_nodes` 预算/慢速攻击：`http_get` 无总截止时间 + `shutdown(wait=True)` 等待在途任务 | 已修复 |
| FREE-3-07 | 中 | `scripts/main_v2.py:1620-1621`（另 `:1536` 本地 collector 读取） | `_fetch` gzip 解压无输出上限（压缩炸弹 OOM） | 已修复 |
| FREE-3-08 | 中 | `scripts/main_v2.py:1269-1398`（1290、1308-1316、1333-1341、1357-1361、1388、1397） | `_clash_yaml_to_uris` 转换缺口：丢 h2/httpupgrade、字符串 `"false"` 误判、tuic/anytls 密码 `/` 回环失败、缺协议 | 已修复 |
| FREE-3-09 | 中 | `scripts/main_v2.py:1037-1067`（1044-1058、1054-1055、1060-1066） | `parse_ss`：base64 userinfo 二次 unquote 破坏密码；`method%3Apassword` 被拒；legacy 带 query 失败 | 已修复 |
| FREE-3-10 | 低 | `scripts/main_v2.py:869,906` | `_parse_transport` 空 `type=` 被当不支持传输层，节点被丢弃 | 已修复 |
| FREE-3-11 | 低 | `scripts/main_v2.py:1157,1187,1212,1222-1226` | `parse_tuic`/`parse_anytls`/`parse_ssh` 正则限制与端口校验 | 已修复 |
| FREE-3-12 | 低 | `scripts/main_v2.py:1417-1422` | `extract_nodes_from_text` 节点正则未剥离 markdown 尾部 `)`/`]` | 已修复 |
| FREE-3-13 | 低 | `scripts/main_v2.py:2168-2174,2188-2191` | `_resolve_test_relay` 在 `chain_relay` 转换失败时静默退化为直连测试 | 已修复 |
| FREE-3-14 | 低 | `scripts/main_v2.py:737,780-789,647-650,802-816` | `setup_environment`/`download_file` 健壮性：版本不校验、部分 exe 永不重下、无效 DB 不删除、GeoLite 无 TTL | 已修复 |
| FREE-3-15 | 低 | `scripts/main_v2.py:849,856,1024,1106,1177,1201` | 空 `sni=` 生成空 `server_name`，未回退 host | 已修复 |
| FREE-3-16 | 低 | `scripts/main_v2.py:1593-1596`（`_fetch_secondary_airport`）、`:1620-1621`（`_fetch`） | 二级机场不处理 gzip；`.gz` 且带 `Content-Encoding: gzip` 时二次解压失败 | 已修复 |
| FREE-3-17 | 低 | `scripts/main_v2.py:1251-1265` | `parse_node_uri` 后处理在 try 之外，异常字段会外泄 | 已修复 |
| FREE-3-18 | 低 | `scripts/main_v2.py:2126-2129` | `_alloc_socks_port` bind 后 close 的 TOCTOU 竞态 | 已修复 |
| FREE-3-19 | 低 | `scripts/main_v2.py:2132-2149` | `_resolve_front_proxy` 正则不支持认证/IPv6/尾斜杠，非法值静默忽略 | 已修复 |
| FREE-3-20 | 低 | `scripts/main_v2.py:1112,1114-1135,1139-1152` | `parse_hysteria2` `obfs=NONE` 大小写敏感；mport 未校验；`_parse_port_range` 死代码 | 已修复 |
| FREE-3-21 | 低 | `scripts/main_v2.py:1509,1640-1644,1693,1750,1777-1805` | `fetch_raw_nodes` 其他：future 异常中止整轮、VPN Gate 不受预算约束、上限静默丢弃 | 已修复 |
| FREE-3-22 | 低 | `scripts/main_v2.py:1830-1903` | `resolve_hosts` 缓存无 TTL、`_DNS_HOST_LOCKS` 无上限、系统 DNS 兜底无超时 | 已修复 |
| FREE-3-23 | 低 | `scripts/main_v2.py:511-517,573,672,647` | `download_file` 使用全局 session 与线程局部不一致；目标为目录时静默返回 | 已修复 |
| FREE-4-01 | 中 | `scripts/main_v2.py:4119–4137`（关键行 4120–4121、4135–4136） | [置信度: 高] `probe_nodes_ippure._fetch_one` 预算 break 仍标 `ippure_attempted=True`（A12 修复残留） | 已修复 |
| FREE-4-02 | 中 | `scripts/main_v2.py:2759`（`res_candidates[key] = r` 后写覆盖）、`2844–2845`（只标 `res_candidates[k]`）、`3577–3589`（按 `raw` 匹配 `chain_failed_raws`） | [置信度: 高] `chain_retest` 对重复/回填节点只标记最后一个，R2-01 降级对保留节点失效 | 已修复 |
| FREE-4-03 | 中 | `scripts/main_v2.py:2826–2828`（跳过）、`2844–2845`（统一标失败） | [置信度: 高] `chain_retest` 跳过 UDP OpenVPN 候选后仍将其标 `_chain_failed`（未测即降级） | 已修复 |
| FREE-4-04 | 中 | `scripts/main_v2.py:3183–3189`（trojan 分支）；对照 `outbound_to_v2ray_link` L3358–3375 | [置信度: 高] `outbound_to_clash` trojan 分支丢失 WS Host 头且不支持 http/httpupgrade 传输 | 已修复 |
| FREE-4-05 | 中 | `scripts/main_v2.py:2715`（签名无 deadline）、`5810`（单机 main）、`6407–6411`（merge） | [置信度: 高] `chain_retest` 无 deadline 约束，且 merge 路径在计算 `merge_deadline_ts` 之前调用 | 已修复 |
| FREE-4-06 | 中 | `scripts/main_v2.py:3742–3758`（`scamalytics_fraud_score` 在 L3425–3449，timeout=10） | [置信度: 高] Scamalytics 兜底补查无 deadline 约束 | 已修复 |
| FREE-4-07 | 低 | `scripts/main_v2.py:3916–3933`（测速）、`4098–4112`（IPPure）、`4184–4198`（AI） | [置信度: 中] 测速/IPPure/AI 探测批次无二分回退：Concord 崩溃或无端口就绪时整批节点被标失败/跳过 | 已修复 |
| FREE-4-08 | 低 | `scripts/main_v2.py:2510–2511`、`2640–2641` | [置信度: 高] `test_batch_nodes` A2 残留：进程在全部端口就绪后退出仍不触发二分回退 | 已修复 |
| FREE-4-09 | 低 | `scripts/main_v2.py:3484–3495`（关键行 3493）；分片赋值在 `6106` | [置信度: 高] `ippure_checked` 节点的 `country="OTHER"` 会覆盖入口 IP 兜底国家 | 已修复 |
| FREE-4-10 | 低 | `scripts/main_v2.py:3377`（trojan）、`3397`（hysteria2）、`3409`（tuic）、`3417`（anytls） | [置信度: 高] `outbound_to_v2ray_link` 密码 `quote` 默认 `safe='/'` 未转义 `/` | 已修复 |
| FREE-4-11 | 低 | `scripts/main_v2.py:3140–3143`（vless）、`3167–3170`（vmess）、`3186–3188`（trojan）；解析侧 `_parse_transport` L867–887 | [置信度: 高] `outbound_to_clash` WS 未映射 `max_early_data`/`early_data_header_name`，且 path 可能带 `?ed=` | 已修复 |
| FREE-4-12 | 低 | `scripts/main_v2.py:3258–3263` 对照 `3106–3114` | [置信度: 高] `outbound_to_v2ray_link` 端口解析无异常保护，与 `outbound_to_clash` 不一致 | 已修复 |
| FREE-4-13 | 低 | `scripts/main_v2.py:2251`、`2255`、`2281–2288` | [置信度: 高] `check_udp_dns` TCP 读取未循环收满、UDP 响应未校验来源、ATYP=3 未处理 | 已修复 |
| FREE-4-14 | 低 | `scripts/main_v2.py:2674–2684`、`2701` | [置信度: 高] `run_liveness_test` 预算日志误报（硬编码 85 分钟 + 全部批次已提交仍报预算上限） | 已修复 |
| FREE-4-15 | 低 | `scripts/main_v2.py:3464–3545`（调用 `resolve_host` L3485、`classify_network_type` L3499 → `get_rdns` L2932–2958 timeout=3） | [置信度: 中] `classify_and_export` 初始分类循环无 deadline 检查，可能串行 DoH rDNS/DNS | 已修复 |
| FREE-4-16 | 低 | `scripts/main_v2.py:3455–3552` | [置信度: 高] `classify_and_export` 读取器未在异常路径关闭 | 已修复 |
| FREE-4-17 | 低 | `scripts/main_v2.py:4024–4025`、`4128–4129`、`3714` | [置信度: 高] `apply_ippure_info` 双栈 IP 不一致只回填首节点，但同组已全标 `ippure_attempted=True` | 已修复 |
| FREE-4-18 | 低 | `scripts/main_v2.py:3432–3436` | [置信度: 中] `scamalytics_fraud_score` 缓存命中 `int(ent["val"])` 在 try 之外 | 已修复 |
| FREE-4-19 | 低 | `scripts/main_v2.py:2954–2957` | [置信度: 高] `get_rdns` 失败的空结果缓存 24 小时 | 已修复 |
| FREE-5-01 | 高 |  | R2-01 修复不完整：回填克隆导致 `chain_failed` 未落到保留节点，仍进入家宽产物 | 已修复 |
| FREE-5-02 | 中 |  | A20 修复不完整：prepare/probe 写入的 `last_run_status.json` 未上传/未提交，CI 中实际丢失 | 已修复 |
| FREE-5-03 | 中 | `scripts/main_v2.py:5505-5511` | `verify_output_artifacts` 对损坏的 concord YAML 直接抛异常而非返回错误列表 | 已修复 |
| FREE-5-04 | 中 | `scripts/main_v2.py:5445-5543` | `verify_output_artifacts` 未校验 `residential.txt` / `airport.txt`（A14 残留） | 已修复 |
| FREE-5-05 | 中 | `scripts/main_v2.py:5346-5362` | `cred_fingerprint` 漏 `obfs` / `alter_id` / openvpn 参数，不同节点被误判重复 | 已修复 |
| FREE-5-06 | 中 | `scripts/main_v2.py:6520` | `--stage=prepare` 等号形式未被识别，会误跑完整单机流水线 | 已修复 |
| FREE-5-07 | 低 | `scripts/main_v2.py:4129,4136`（由 `:6161-6165` 调用） | A12 残留：`probe_nodes_ippure` 在 deadline 于首次尝试前命中时仍标 `ippure_attempted=True` | 已修复 |
| FREE-5-08 | 低 | `scripts/main_v2.py:4292-4293,4338-4354,4386-4398` | `export_all` 单节点隔离不完整：`make_node_name` 在 try 外，`fraud_score=None` 会炸整轮导出 | 已修复 |
| FREE-5-09 | 低 | `scripts/main_v2.py:5365-5385,5403-5420`；`.gitignore:11` | `load_previous_export_count` 主数据源被 gitignore，CI 恒走 `v2ray.txt` 回退；`filter_policy.json` 的 `unique_exported` 未被读取 | 已修复 |
| FREE-5-10 | 低 | `scripts/main_v2.py:5698-5895` | A20 残留：单机 `main()` 完全不写 `last_run_status.json` | 已修复 |
| FREE-5-11 | 低 | `scripts/main_v2.py:6299,6352-6369,6455-6456` | `run_stage_merge` 对损坏 meta / 非列表分片 / `src_id=None` 缺防御，异常时状态停留 `running` | 已修复 |
| FREE-5-12 | 低 | `scripts/main_v2.py:6016-6017,6231-6233` | prepare 无候选未写 aborted 状态；probe 环境变量非法会崩、测活 deadline 未 clamp 到 job deadline | 已修复 |
| FREE-5-13 | 低 | `scripts/main_v2.py:4483-4492` | `_group_names_by_region` 无 break，节点名可同时进入多个地区组 | 已修复 |
| FREE-5-14 | 低 | `scripts/main_v2.py:5720,5909`；`parse_vmess` L940-1005；`BLACKLIST_NAME_HINTS` L1244 | `BLACKLIST_NAME_HINTS` 只检查 URI fragment，vmess 的 `ps` 名称绕过黑名单 | 已修复 |
| FREE-5-15 | 低 | `scripts/main_v2.py:6524`；`README` 模板 L5245（“14 分片并发 matrix”）；`.github/workflows/update.yml:169`（`--shards 14`） | `--shards` 默认 10 与 README/update.yml 的 14 不一致 | 已修复 |
| FREE-5-16 | 低 | `scripts/main_v2.py:5556-5559,5569-5584` | `update_residential_state` 重复 key 重复累加 `alive_count`；`load_residential_state` 单条坏数据丢弃全部状态 | 已修复 |
| FREE-6-01 | 中 | `airport/subscribe/collect.py:206-220`；`.github/workflows/airport.yml:74-126`（origin/main） | [置信度 高] R2-02 残留：collect-shard 的冷却/有效域名过滤仍读仓库冻结快照 | 已修复 |
| FREE-6-02 | 中 | `airport/subscribe/collect.py:167-175`（重点 173-174） | [置信度 高] discover 合并 crawled 记录时用空 coupon/api_prefix 覆盖已有值 | 已修复 |
| FREE-6-03 | 中 | `airport/subscribe/airport.py:490-493`；`airport/subscribe/renewal.py:471-473`、`515-523`（交叉） | [置信度 高] 获取免费套餐的瞬时失败被当作“无免费套餐”写入 14 天冷却 | 已修复 |
| FREE-6-04 | 中 | `airport/subscribe/mailtm.py:702`（Emailnator）、`:142`（RootSh）、`:634`（MOAKT） | [置信度 中] mailtm 多处 `response.getheader("Set-Cookie")` 只取第一条 Set-Cookie | 已修复 |
| FREE-6-05 | 中 | `airport/subscribe/airport.py:867-872`；`airport/subscribe/crawl/helpers.py:497`、`263-265`（交叉） | [置信度 高] `AirPort.check_protocol` 缺少 `hy2://`，纯 hy2 订阅被判过期 | 已修复 |
| FREE-6-06 | 中 | `airport/subscribe/airport.py:395-396`、`467-469` | [置信度 中] register 在 HTTP 200 但响应非 JSON 时递归重注册同一邮箱，可能丢失已注册账号 | 已修复 |
| FREE-6-07 | 中 | `airport/subscribe/discovery.py:478-494`（重点 487-494）、`:202-216` | [置信度 中] `TelegramSource._page_urls` 在 cursor==0 时直接返回空，且不包含首页 | 已修复 |
| FREE-6-08 | 低 | `airport/subscribe/collect.py:341-342`、`391-400`；`airport/subscribe/clash.py:71-72`、`120` | [置信度 高] `--skip` 模式下导出节点仍带 `liveness`/`sub` 字段（B6 修复后的拷贝副作用） | 已修复 |
| FREE-6-09 | 低 | `airport/subscribe/collect.py:85`、`:481`；`airport/subscribe/discovery.py:859` | [置信度 高] `multi_thread_run` 返回 None 时直接下标/解包，存在潜在 TypeError | 已修复 |
| FREE-6-10 | 低 | `airport/subscribe/airport.py:447-460` vs `:257-260` | [置信度 中] register 跟随重定向后未更新 `fetch`/`send_email` | 已修复 |
| FREE-6-11 | 低 | `airport/subscribe/airport.py:989-990`；`airport/subscribe/subconverter.py:156` | [置信度 高] decode 中 `subconverter.convert` 未捕获异常（缺二进制时 ValueError 冒泡） | 已修复 |
| FREE-6-12 | 低 | `airport/subscribe/airport.py:312-320`、`:590` | [置信度 中] `email_whitelist_suffix` 为字符串/字典时被当作字符序列 | 已修复 |
| FREE-6-13 | 低 | `airport/subscribe/mailtm.py:62-87`（重点 71-84） | [置信度 中] `monitor_account` 超时后返回 `messages[0]`（可能是旧邮件/欢迎邮件），且假设最新在前 | 已修复 |
| FREE-6-14 | 低 | `airport/subscribe/mailtm.py:484-494`、`:508-511` | [置信度 高] `MailTM.get_account` 忽略 `_generate_jwt` 失败，返回不可用账号 | 已修复 |
| FREE-6-15 | 低 | `airport/subscribe/mailtm.py:763-764`；`airport/subscribe/utils.py:350-363` | [置信度 中] Emailnator 用 `isb64encode(padding=False)` 过滤 messageID，可能误杀无填充/base64url ID | 已修复 |
| FREE-6-16 | 低 | `airport/subscribe/mailtm.py:960-968` | [置信度 中] GuerrillaMail 仅在 excerpt 长度 < 40 时拉取完整正文 | 已修复 |
| FREE-6-17 | 低 | `airport/subscribe/mailtm.py:715`、`:824`、`:881`、`:923` vs `:56` | [置信度 高] Emailnator 忽略 retry 参数；TempMailPlus/MailDrop/GuerrillaMail 的 `get_account` 签名与基类不一致 | 已修复 |
| FREE-6-18 | 低 | `airport/subscribe/mailtm.py:141-146`、`:177-178`、`:142` | [置信度 高] RootSh 的 bytes/str 混用与字符串布尔比较（未使用类） | 已修复 |
| FREE-6-19 | 低 | `airport/subscribe/collect.py:422`、`:527`；`airport/subscribe/workflow.py:130-137` | [置信度 高] `workflow.cleanup(workspace, [])` 是空操作 | 已修复 |
| FREE-6-20 | 低 | `airport/subscribe/collect.py:490-493` vs `:419-420` | [置信度 高] 非 dump 路径 `valid-domains.txt` 用 `extract_domain`，与 dump 路径 `normalize_domain` 格式不一致 | 已修复 |
| FREE-6-21 | 低 | `airport/subscribe/collect.py:352-363` | [置信度 高] clash 子进程无 try/finally，固定 sleep 等待 | 已修复 |
| FREE-6-22 | 低 | `airport/subscribe/collect.py:451-455` | [置信度 中] convert 成功但产物缺失时 `shutil.move` 未捕获 | 已修复 |
| FREE-6-23 | 低 | `airport/subscribe/discovery.py:742-754`；`airport/subscribe/airport.py:279-305` | [置信度 中] `DomainValidator` 在配置拉取失败时按 `default=True` 拒绝域名 | 已修复 |
| FREE-7-01 | 高 | `airport/subscribe/urlvalidator.py:114,137-141`；`airport/subscribe/clash.py:137,158`；`airport/subscribe/pipeline.py:197-208`；`airport/subscribe/collect.py:368-3 | B7 端口白名单/回环拒绝使 `clash.check` 恒为 False（B7 修复回归） | 已修复 |
| FREE-7-02 | 高 | `airport/subscribe/urlvalidator.py:144-147`；`airport/subscribe/merge_shards.py:215-216,339-340`；`airport/subscribe/crawl/helpers.py:221-224`（跨文件） | DNS 解析失败被当作“不安全”永久剪除订阅（B7 修复回归） | 已修复 |
| FREE-7-03 | 高 | `airport/subscribe/merge_shards.py:353-362`；`.github/workflows/airport.yml:172-174`（跨文件） | R2-02 未修全：`valid-domains.txt` 回读后从未被 `merge_shards.py` 读取 | 已修复 |
| FREE-7-04 | 高 | `airport/subscribe/subconverter.py:156`；`airport/subscribe/pipeline.py:249`；`airport/subscribe/airport.py:990`、`airport/subscribe/collect.py:451`（跨文件） | `subconverter.convert` 在二进制缺失时抛 `ValueError`，调用方未捕获 | 已修复 |
| FREE-7-05 | 高 | `airport/subscribe/renewal.py:675-681,787-789` | 仅凭优惠券续期是死代码：`add_traffic_flow` 允许但 `flow` 拒绝空 package | 已修复 |
| FREE-7-06 | 高 | `airport/subscribe/renewal.py:145-171`（`order`）、`198-225`（`payment`）、`424-452`（`submit_ticket`） | 非幂等 POST 在响应解析异常时重试，可能重复下单/提交工单 | 已修复 |
| FREE-7-07 | 高 | `airport/subscribe/push.py:50-52,410-417` | `PushToLocal.raw_url` 未使用 `LOCAL_BASEDIR`，与 `_storage` 路径不一致 | 已修复 |
| FREE-7-08 | 高 | `airport/subscribe/workflow.py:102-108`；`airport/subscribe/pipeline.py:147-148`；`airport/subscribe/utils.py:608-618`（跨文件） | `workflow.executewrapper` 不捕获异常，多进程模式单任务异常中止整轮 | 已修复 |
| FREE-7-09 | 高 | `airport/subscribe/merge_shards.py:409-415`；`airport/subscribe/utils.py:330-347`（跨文件） | 合并结果为空时旧文件不被覆盖，Release 继续发布上一轮死数据 | 已修复 |
| FREE-7-10 | 高 | `airport/subscribe/merge_shards.py:324-325`；`airport/subscribe/utils.py:643-663`（跨文件） | 健康检查异常返回 `None` 被当作健康保留 | 已修复 |
| FREE-7-11 | 高 | `airport/subscribe/pool_helpers.py:63-83`；`airport/subscribe/merge_shards.py:176,369-370,396-399` | `normalize_domain` 保留 scheme：按域名限流被绕过，blocked/valid/domains 匹配分裂 | 已修复 |
| FREE-7-12 | 高 | `airport/subscribe/urlvalidator.py:114,137-138`；`airport/subscribe/merge_shards.py:215-216`；`airport/subscribe/airport.py:694`（跨文件） | `SAFE_PORTS` 过窄，非白名单端口的合法订阅/面板 URL 被永久剪除 | 已修复 |
| FREE-7-13 | 中 | `airport/subscribe/merge_shards.py:105-107,116-124` | 扁平目录损坏文件不计入 `corrupt`；超出 `--shard-count` 的 `shard-N` 被静默忽略 | 已修复 |
| FREE-7-14 | 中 | `airport/subscribe/merge_shards.py:237-243`；`airport/subscribe/pool_helpers.py:18-27` | `check_sub_health` 先截断读取再 gzip 解压，大 gzip 订阅绕过校验；`br`/`deflate` 未处理 | 已修复 |
| FREE-7-15 | 中 | `airport/subscribe/merge_shards.py:144-153` | `_check_subscription_nodes` 协议 scheme 大小写敏感、URL-safe base64 未解码 | 已修复 |
| FREE-7-16 | 中 | `airport/subscribe/renewal.py:491-520,540-560,582-607` | `get_subscribe_info`/`get_free_plan`/`isfree` 字段类型假设过强，单字段异常丢弃整段结果 | 已修复 |
| FREE-7-17 | 中 | `airport/subscribe/workflow.py:243-266,305-313` | `refresh` 备注更新单条坏记录中止全部；本地配置非原子写；push 结果被忽略 | 已修复 |
| FREE-7-18 | 中 | `airport/subscribe/clash.py:31,38-39`；`airport/subscribe/pipeline.py:191-206` | `clash`/`pipeline` 固定 9090/7890 端口且无 try/finally 清理进程 | 已修复 |
| FREE-7-19 | 中 | `airport/subscribe/workflow.py:120-125`；`airport/subscribe/pipeline.py:184,209`；`airport/subscribe/clash.py:50`；`airport/subscribe/airport.py:841-842`（跨文件） | `liveness_fillter` 仅对死节点移除 `sub`，存活节点携带 `sub`（含 token）进入 config/导出 | 已修复 |
| FREE-7-20 | 中 | `airport/subscribe/workflow.py:130-137`；`airport/subscribe/collect.py:422,527`（跨文件） | `workflow.cleanup` 在所有现有调用点都收到空列表，实际从不清理 | 已修复 |
| FREE-7-21 | 中 | `airport/subscribe/push.py:78-88,94-104` | `push_to` 的 `_generate_payload` 在 try 外、`_storage` 返回值被忽略、`_is_success` 先读空响应体 | 已修复 |
| FREE-7-22 | 中 | `airport/subscribe/push.py:559-587` | `get_instance` 空白 token 遮蔽 `PUSH_TOKEN`、engine 大小写敏感、`devbin` 不可用 | 已修复 |
| FREE-7-23 | 中 | `airport/subscribe/push.py:46-60` | `PushTo._storage` 路径逃逸且非原子写 | 已修复 |
| FREE-7-24 | 中 | `airport/subscribe/renewal.py:76-87,124-134` | `get_cookies` 死代码覆盖 headers；`login` 异常分支二次读取响应体 | 已修复 |
| FREE-7-25 | 中 | `airport/subscribe/pipeline.py:61-98,131-138` | `assign_sites` 重复任务处理不一致：先自增 `globalid`、丢弃 `push_to`、首分支不校验 `push_name` | 已修复 |
| FREE-7-26 | 低 | `merge_shards.py:329` | `int(prev.get("count", 0))` 对损坏的 `transient-failures.json` 会抛异常中止 merge | 已修复 |
| FREE-7-27 | 低 | `pipeline.py:53-54` | `assign_sites` 每次调用都对所有非 TEMPORARY 站点 `errors += 1`（即使存活），语义与 `refresh` 重置逻辑耦合且当前 `refresh` 无调用方 | 已修复 |
| FREE-7-28 | 低 | `urlvalidator.py:100-110` | `_is_public_ip_obj` 未排除 CGNAT `100.64.0.0/10`（第一轮低优先观察仍未修） | 已修复 |
| FREE-7-29 | 低 | `urlvalidator.py:145` | `is_safe_public_url` 的 `getaddrinfo` 无超时，DNS 慢时阻塞健康检查/请求线程 | 已修复 |
| FREE-7-30 | 低 | `pool_helpers.py:114-119` | `load_blocked_map` 未捕获编码/IO 异常，`collect.py` 调用处无 try，坏文件可中断 collect | 已修复 |
| FREE-7-31 | 低 | `pool_helpers.py:18-34` | `decode_response_preview` 仅支持 gzip；`is_html_body` 未处理 BOM | 已修复 |
| FREE-7-32 | 低 | `subconverter.py:95-103,142` | `generate_conf` 对 `ver=5.5` 之类值 `int()` 抛错被裸 except 吞成 False；裸 except 捕获 BaseException | 已修复 |
| FREE-7-33 | 低 | `clash.py:45,97,117-122` | `filter_proxies` 可能把 `None` 加入 `unique_names`；set 顺序使组内节点顺序不确定；`generate_config` 非原子写 | 已修复 |
| FREE-7-34 | 低 | `merge_shards.py:416-426,449-458` | `merge-report.json` 写入仓库目录但 workflow 不发布；`sorted_subs` 为空时 gist 不更新（旧数据残留） | 已修复 |
| FREE-7-35 | 低 | `workflow.py:211-213,160-167,316-318` | `merge_config` 对含 `renew` 的站点跳过去重；`exists` 订阅列表顺序敏感；`standard_sub` token 长度限制 16–32 | 已修复 |
| FREE-7-36 | 低 | `pipeline.py:229,252-256` | `convert_proxies` 源文件非原子写、转换后不清理临时文件、读取异常直接冒泡 | 已修复 |
| FREE-7-37 | 低 | `renewal.py:491-496,145,213` | `get_free_plan` 取 PACKAGES 顺序最后一个免费套餐而非最长周期；`order` 注解 `str` 实返 None；`payment` 返回非布尔真值 | 已修复 |
| FREE-7-38 | 低 | `push.py:105,108,129,219,324,520` | `push_to` 非异常路径 `_error_handler` 打印 `NoneType: None`；重试无退避；Gist 文件名/QBin 密码未 URL 编码 | 已修复 |
| FREE-7-39 | 低 | `merge_shards.py:46-50,244-249` | `check_sub_health` 把 3xx/其他 4xx 与 SSL 证书错误归为 transient；`_read_lines` 未去 BOM 且每行 `trim` 两次 | 已修复 |
| FREE-8-01 | 中 | `airport/subscribe/utils.py:141-146, 164-166` | `http_get` 丢弃非 UTF-8 纯文本响应；gzip + `max_size` 截断也失败 | 已修复 |
| FREE-8-02 | 中 | `airport/subscribe/utils.py:281-310`（核心 298-306） | `encoding_url` 对含中文 query 二次编码、丢弃空值参数，且只处理 `\u4e00-\u9fa5` | 已修复 |
| FREE-8-03 | 中 | `airport/subscribe/utils.py:405-420` | `hide` 泄露 URL userinfo 凭据；非 URL 字符串泄露前 8 位 | 已修复 |
| FREE-8-04 | 中 | `airport/subscribe/utils.py:458-467, 492-496` | `NoRedirect` 只拦截 302，301/303/307/308 仍会跟随重定向（潜在 SSRF 绕过） | 已修复 |
| FREE-8-05 | 低 | `airport/subscribe/utils.py:48-50` | `_build_safe_opener` 的 `ProxyHandler` 只映射单一 scheme，HTTP 代理不代理 HTTPS 目标 | 已修复 |
| FREE-8-06 | 低 | `airport/subscribe/utils.py:481, 497-505` | `http_post` 递归重试丢失 `timeout`，且对 SSRF 拒绝的 URL 也重试 | 已修复 |
| FREE-8-07 | 中 | `airport/subscribe/utils.py:233-249` | `cmd` 无超时，外部二进制挂起会拖死整个任务 | 已修复 |
| FREE-8-08 | 中 | `airport/subscribe/utils.py:643-663`；调用方 `airport/subscribe/collect.py:78-88`、`airport/subscribe/discovery.py:850-858` | `multi_thread_run` 把工作线程异常吞成 `None`，部分调用方直接下标/解包导致 `TypeError` | 已修复 |
| FREE-8-09 | 中 | `airport/subscribe/utils.py:96-103`；调用方 `airport.py:364, 598, 664`、`mailtm.py:502, 828, 884, 934` | `random_chars` 使用非密码学随机数生成注册账号密码，且长度超过字符池会抛 `ValueError` | 已修复 |
| FREE-8-10 | 低 | `airport/subscribe/utils.py:377-395` | `load_dotenv` 截断值中的 `#`、不剥离引号、覆盖已有环境变量 | 已修复 |
| FREE-8-11 | 低 | `airport/subscribe/utils.py:174-189` | `extract_domain` 在 URL 无路径时把 query/fragment/userinfo 并入域名 | 已修复 |
| FREE-8-12 | 低 | `airport/subscribe/utils.py:438-455` | `mask` 的 token 正则不匹配 `-_.`，会丢弃其他 query 参数，无路径 URL 会打错误日志 | 已修复 |
| FREE-8-13 | 低 | `airport/subscribe/utils.py:192-217` | `extract_cookie` 对单条 header 内多个 `;` 分隔 cookie、空值 cookie 处理不完整 | 已修复 |
| FREE-8-14 | 低 | `airport/subscribe/utils.py:136-151, 54-63` | `http_get` 未关闭响应、每次请求新建 opener，无连接复用 | 已修复 |
| FREE-8-15 | 低 | `airport/subscribe/utils.py:152-166` | `http_get` 重试策略只覆盖 503-with-token / 超时 / SSLError，且 `except Exception` 过宽 | 已修复 |
| FREE-8-16 | 低 | `airport/subscribe/utils.py:350-363` | `isb64encode` 不识别 URL-safe base64，且 `$` 允许尾随换行 | 已修复 |
| FREE-8-17 | 低 | `airport/subscribe/utils.py:423-435`（`parse_token`）、`458-467`（`NoRedirect`）、`470-505`（`http_post`）、`529-541`（`url_complete`）、`544-580`（`load_emoji_pattern`/`get | 多处死代码；`load_emoji_pattern` 默认路径不存在且 `re.compile` 异常未捕获 | 已修复 |
| FREE-8-18 | 低 | `airport/subscribe/utils.py:252-263` | `chmod` 在未知平台以 `sys.exit(0)` 退出且忽略 `chmod` 失败 | 已修复 |
| FREE-8-19 | 低 | `airport/subscribe/utils.py:330-347` | `write_file` 非原子、拒绝空列表、裸 `except` | 已修复 |
| FREE-8-20 | 低 | `airport/subscribe/executable.py:7-29, 32-41` | `get_cpu_architecture` 未匹配 Windows `ARM64`；`which_bin` 在库函数内 `sys.exit(1)` | 已修复 |
| FREE-8-21 | 低 | `airport/subscribe/logger.py:18-35, 28-29` | `Logger` 在 root logger 已有 handler 时跳过文件/控制台 handler 与级别设置；导入即创建日志文件、无轮转、含 Python 2 死代码 | 已修复 |
| FREE-8-22 | 低 | `airport/subscribe/origin.py:11-39` | `Origin.get_expire` 裸 `except` 吞掉 `BaseException`；`ExpireInfo` 可变 dataclass 作为枚举值 | 已修复 |
| FREE-8-23 | 低 | `airport/subscribe/__init__.py:1-5`；`airport/subscribe/outbound/__init__.py:3-20` | 导入时 `sys.path.append(PATH)` 产生全局副作用，`outbound/__init__.py` 依赖绝对导入 | 已修复 |
| FREE-8-24 | 中 | `airport/subscribe/outbound/base.py:88-99, 112-121` | `verify` 不归一化 `item["type"]` 为小写；`proxy_exists` 类型比较大小写敏感 | 已修复 |
| FREE-8-25 | 中 | `airport/subscribe/outbound/base.py:102-121` | `proxy_exists` 对 http/socks5 只要端点已有任意协议就判重，误删同端口的 http/socks5 节点 | 已修复 |
| FREE-8-26 | 低 | `airport/subscribe/outbound/base.py:31-55, 96-99` | `verify` 在校验完成前修改入参，失败时留下部分变更；`except Exception` 静默吞异常 | 已修复 |
| FREE-8-27 | 中 | `airport/subscribe/outbound/builtin.py:36-40`；`airport/subscribe/outbound/common.py:190-193` | `RematchVerifier` 允许缺少 `target-rematch-name` 与 `target-sub-rule` 的 rematch 节点 | 已修复 |
| FREE-8-28 | 中 | `airport/subscribe/outbound/common.py:32-53` | `normalize_name`/`normalize_server` 把 `None` 转成 `"None"`/`"none"` 并通过校验；IPv6 方括号未剥离 | 已修复 |
| FREE-8-29 | 低 | `airport/subscribe/outbound/common.py:154-161` | `finalize_auth` 接受 `True`、列表、字典、纯空白字符串作为凭据 | 已修复 |
| FREE-8-30 | 低 | `airport/subscribe/outbound/common.py:170-175` | `ensure_non_negative_number` 对 `"1.5"`/`"1e3"` 字符串抛 `ValueError`，对浮点 `1.5` 又截断通过 | 已修复 |
| FREE-8-31 | 低 | `airport/subscribe/outbound/common.py:56-72` | `check_ports` 接受 `True` 作为端口 1、`443.5` 作为 443，且不归一化 `item["port"]` | 已修复 |
| FREE-8-32 | 低 | `airport/subscribe/outbound/common.py:67-72, 366-367` | hysteria/hysteria2 仅写 `ports` 时，`port: 0`/`False`/`[]` 也被当作“未填端口”放行 | 已修复 |
| FREE-8-33 | 低 | `common.py:229-233`（`bbr-profile`）；`hysteria.py:66-71`（`obfs`）；`mieru.py:35-41`（`transport`/`multiplexing`/`handshake-mode`）；`sudoku.py:23-28, 40-45`（`aead-meth | 可选字段 `null` 处理不一致：多个验证器接受 `None` 并把 `null` 留在输出中 | 已修复 |
| FREE-8-34 | 低 | `airport/subscribe/outbound/common.py:207-226` | `verify_traffic` 只把精确字符串 `"null"` 弹出，`None` 被拒；`verify_congestion_controller` 对 `None` 直接拒绝 | 已修复 |
| FREE-8-35 | 低 | `airport/subscribe/outbound/common.py:164-167, 178-181` | `ensure_number` 接受数值字符串但不归一化；`quote_numeric_fields` 不 trim 数值字符串 | 已修复 |
| FREE-8-36 | 低 | `airport/subscribe/outbound/http.py:10-22` | `_UserPassVerifier` 跳过 `0`/`False` 用户名密码并保留原值；数值字符串未 trim | 已修复 |
| FREE-8-37 | 低 | `airport/subscribe/outbound/hysteria.py:43-48` | `HysteriaVerifier.auth_field` 只要存在 `auth-str` 键就选它，空 `auth-str` 会压掉有效的 `auth_str` | 已修复 |
| FREE-8-38 | 低 | `airport/subscribe/outbound/mieru.py:35-41` | `MieruVerifier` 接受小写 `transport` 但不归一化；`transport: null` 通过并保留 `null` | 已修复 |
| FREE-8-39 | 中 | `airport/subscribe/outbound/overlay.py:53-55` | `ZeroTierVerifier` 只校验长度 16，不校验十六进制；整数 `network` 也通过 | 已修复 |
| FREE-8-40 | 低 | `airport/subscribe/outbound/overlay.py:15-22` | `EasyTierVerifier` 接受空字典 peer 与 `[None]` listener | 已修复 |
| FREE-8-41 | 低 | `airport/subscribe/outbound/quic.py:44-46` | `TuicVerifier` 接受负数 `heartbeat-interval`/`request-timeout` 等数值字段 | 已修复 |
| FREE-8-42 | 中 | `airport/subscribe/outbound/shadowsocks.py:133-138` | `ShadowsocksVerifier` 插件必填项用 `str(None)` 判真，`host: null` 等通过校验 | 已修复 |
| FREE-8-43 | 低 | `airport/subscribe/outbound/shadowsocks.py:123-145` | `ShadowsocksVerifier` 对 shadow-tls 只校验 host、kcptun 不校验 opts、空 plugin 跳过 plugin-opts 校验 | 已修复 |
| FREE-8-44 | 低 | `airport/subscribe/outbound/shadowsocks.py:160-161` | `ShadowsocksRVerifier.duplicate_key` 忽略密码/obfs，同端点不同密码节点被误判重复 | 已修复 |
| FREE-8-45 | 低 | `airport/subscribe/outbound/snell.py:33-38` | `SnellVerifier` 拒绝 mihomo 已支持的 version 6；非 mihomo 路径又接受 v4/v5 | 已修复 |
| FREE-8-46 | 低 | `airport/subscribe/outbound/snell.py:40-50` | `SnellVerifier` 拒绝空 `obfs-opts: {}`，但接受 `mode: null` | 已修复 |
| FREE-8-47 | 低 | `airport/subscribe/outbound/sudoku.py:29-37` | `SudokuVerifier` 的 padding 顺序校验用 `int()` 截断，浮点 `min > max` 可通过 | 已修复 |
| FREE-8-48 | 中 | `airport/subscribe/outbound/tls.py:48-64` | `verify_reality_opts` 接受含空白的 `short-id`，但 mihomo（Go `hex.DecodeString`）会拒绝 | 已修复 |
| FREE-8-49 | 低 | `airport/subscribe/outbound/tls.py:67-78`；`airport/subscribe/outbound/anytls.py:18-23` | `verify_optional_str_dict` 在 `required_keys` 为空时只检查 dict 类型；AnyTLS 三个 opts 均未传必填键 | 已修复 |
| FREE-8-50 | 低 | `airport/subscribe/outbound/transport.py:150-246` | 传输层 opts 校验不一致：空 dict 被拒/被放行不一，部分嵌套字段未校验 | 已修复 |
| FREE-8-51 | 低 | `airport/subscribe/outbound/trojan.py:15-27` | `TrojanVerifier` 拒绝 `network: httpupgrade`；非 mihomo 路径不校验 `reality-opts` | 已修复 |
| FREE-8-52 | 中 | `airport/subscribe/outbound/vless.py:67-69`；对比 `airport/subscribe/outbound/vmess.py:26, 289-302` | `VlessVerifier` 拒绝 `network: httpupgrade`，与 VMess 处理不一致 | 已修复 |
| FREE-8-53 | 低 | `airport/subscribe/outbound/vless.py:40-44` | `verify_vless_encryption` 跳过长度 < 20 的段，不校验其内容 | 已修复 |
| FREE-8-54 | 中 | `airport/subscribe/outbound/vmess.py:40-44` | `VmessVerifier` 在 `is_mihomo=False` 时拒绝 `network: tcp`，且缺省网络设为 `ws` | 已修复 |
| FREE-8-55 | 低 | `airport/subscribe/outbound/vmess.py:49-50` | `VmessVerifier` 接受字符串/负数/小数 `alterId` 且不归一化 | 已修复 |
| FREE-8-56 | 低 | `airport/subscribe/outbound/vmess.py:42, 58-62` | `VmessVerifier` 非 mihomo 允许 `network: grpc` 却拒绝任何 `grpc-opts` | 已修复 |
| FREE-8-57 | 低 | `airport/subscribe/outbound/vpn.py:41-56` | `WireGuardVerifier` 不校验 `allowed-ips` 类型；`duplicate_key` 忽略 `peers` | 已修复 |
| FREE-9-01 | 高 | `airport/subscribe/crawl/helpers.py:315-360`（关键 L354–L357） | `is_expired` 把 `total=0`、`expire=0`、缺失 `total` 误判为不可用/已过期 | 已修复 |
| FREE-9-02 | 中 | `airport/subscribe/crawl/helpers.py:453-465`（关键 L458、L463）；调用点 L424 | `_looks_like_subscription` 对整段分块数据严格 UTF-8 解码，分块边界/尾部非法字节会误杀有效订阅 | 已修复 |
| FREE-9-03 | 中 | `airport/subscribe/crawl/helpers.py:500-503`；相关 `airport/subscribe/utils.py:350-363` | `_looks_like_subscription` 的 base64 判定既误放行又漏 URL-safe base64 | 已修复 |
| FREE-9-04 | 中 | `airport/subscribe/crawl/helpers.py:497`；依赖 `airport/subscribe/airport.py:867-872` | `_looks_like_subscription` 协议正则漏 `hy2://`，纯 hy2 订阅被判不可用 | 已修复 |
| FREE-9-05 | 中 | `airport/subscribe/crawl/extract.py:17`、`:90`、`:130` | `extract.py` 的 `PROTOCOL_REGEX` 截断 IPv6 与含特殊字符的节点 URI | 已修复 |
| FREE-9-06 | 中 | `airport/subscribe/crawl/extract.py:53-61`、`:97-102` | `extract_subscribes` 的 `include` 参数没有起到过滤作用 | 已修复 |
| FREE-9-07 | 中 | `airport/subscribe/crawl/extract.py:15-16`、`:95` | `SUB_REGEX` 截断 token 后的 query 参数与超长 token，`EXTRA_REGEX` 可能吞入 HTML 实体/尾随标点 | 已修复 |
| FREE-9-08 | 中 | `scripts/vpngate_source.py:185-194`、`:308` | `vpngate_state.json` 损坏/旧格式时 `fetch_vpngate_uris` 直接抛异常，整轮 VPN Gate 节点丢失 | 已修复 |
| FREE-9-09 | 中 | `scripts/vpngate_source.py:27-30`、`:164-172` | VPN Gate 官方 API 保留明文 HTTP 回退，可被中间人篡改节点配置 | 已修复 |
| FREE-9-10 | 中 | `scripts/test_parsers.py:11-12`、`:119-141`、`:353-366` | `test_parsers.py` 仍按旧内核 `runtime/mihomo` 与 `mihomo -t` 校验，生产已切换 Concord，内核校验被静默跳过或测错二进制 | 已修复 |
| FREE-9-11 | 中 | `airport/subscribe/config/models.py:53-54`、`:315-318`、`:327`、`:347-372` | `SiteConfig.parse`/`to_dict` 丢失 `uris`/`proxies` 与运行时字段，配置往返会丢数据 | 已修复 |
| FREE-9-12 | 低 | `airport/subscribe/crawl/helpers.py:194-201`、`:214-215`、`:237-238`、`:285-296` | `check_status` 把瞬时网络失败标成“已过期”（`connectable` 默认 True 且从未传 False） | 已修复 |
| FREE-9-13 | 低 | `airport/subscribe/crawl/helpers.py:245-252`、`:458-465` | `check_status` 不处理 `Content-Encoding: gzip`，压缩响应会被判不可用 | 已修复 |
| FREE-9-14 | 低 | `airport/subscribe/crawl/helpers.py:267-284` | `check_status` 仅重试 403/503，且 `token is error` 大小写敏感 | 已修复 |
| FREE-9-15 | 低 | `airport/subscribe/crawl/extract.py:81-92` | `extract_subscribes` 的 `url=` 分支：子串判断、`parse_qs` 破坏 `+`、排除 `EXTRA_REGEX` 链接 | 已修复 |
| FREE-9-16 | 低 | `airport/subscribe/crawl/extract.py:53-61`、`:103-108`、`:138-140` | `extract_subscribes` 的异常回退/大小写/宽泛捕获问题 | 已修复 |
| FREE-9-17 | 低 | `scripts/vpngate_source.py:231` | `update_vpngate_state` 对无目录的相对文件名抛 `FileNotFoundError` | 已修复 |
| FREE-9-18 | 低 | `scripts/vpngate_source.py:38`、`:44-46` | `safe_token` 的 `$` 允许尾随换行 | 已修复 |
| FREE-9-19 | 低 | `scripts/vpngate_source.py:130-149`（关键 L136-146） | `_parse_mirror_json` 对非字符串字段直接 `.strip()`，单条坏数据使整个镜像回退失败 | 已修复 |
| FREE-9-20 | 低 | `scripts/vpngate_source.py:67-89`（关键 L67、L72） | `parse_ovpn_safe` 拒绝带缩进的指令与 IPv6 方括号 `remote` | 已修复 |
| FREE-9-21 | 低 | `scripts/vpngate_source.py:108-112`、`:161`、`:240-242`、`:260-261`、`:313` | `vpngate_source.py` 若干排序/解析/资源边角 | 已修复 |
| FREE-9-22 | 低 | `airport/subscribe/config/models.py:126-150`（关键 L137-138） | `TaskParams.apply_to_site` 漏掉 `enable`，且 `check_alive` 只能关不能开 | 已修复 |
| FREE-9-23 | 低 | `airport/subscribe/config/models.py:445`、`:454`、`:460-466` | `PageJob.expand_urls` 无上限；`PageJob.parse` 对 `headers` 非 dict 静默忽略 | 已修复 |
| FREE-9-24 | 低 | `airport/subscribe/config/models.py:56-66`、`:115`、`:778-787`、`:948-955` | `config/models.py` 若干边界：`NodeInput.empty` 不一致、`TaskParams.merge` 引用共享、`GroupConfig` 重复目标、`CrawlConfig` null 数组 | 已修复 |
| FREE-9-25 | 低 | `airport/subscribe/config/parse.py:110-115`、`:131` | `config/parse.py` 统一 `trim` 会裁剪密码；`number` 接受 NaN/Infinity | 已修复 |
| FREE-9-26 | 低 | `airport/subscribe/crawl/models.py:31-39`、`:41-77` | `ChannelResult.merge`/`add_subscribe` 会累积重复 `SubItem` | 已修复 |
| FREE-9-27 | 低 | `airport/subscribe/crawl/channels/page.py:45-46`；相关 `config/models.py:37-47` | `PageChannel.crawl` 只检查 `job.push_to`，忽略 `job.task.push_to` | 已修复 |
| FREE-9-28 | 低 | `airport/subscribe/crawl/channels/page.py:67-68`、`:85-86` | `PageChannel.fetch` 自定义 headers 覆盖默认 UA；`fetch_many` 传字符串会按字符迭代 | 已修复 |
| FREE-9-29 | 低 | `airport/subscribe/crawl/base.py:23-25`；`crawl/helpers.py:98-101`、`:121-144` | `crawl/base.py` 注册覆盖、`fetch_jobs` 非 list 入参、`is_reachable` 对 HTTPError 返回 True | 已修复 |
| FREE-9-30 | 低 | `scripts/test_parsers.py:282`、`:89-92`、`:61` | `test_parsers.py` 两处断言过弱：`"up" in parsed_ovpn` 只查 key；IPv6 样本未断言方括号被剥离 | 已修复 |
| FREE-9-31 | 低 | `scripts/test_parsers.py:378-385`、`:491`、`:597`、`:712`、`:718`、`:720-721`、`:884-889` | `test_parsers.py` 锁定旧预算默认值与模板/版本硬编码，修复或模板同步后会误报 | 已修复 |
| FREE-9-32 | 低 | `scripts/test_parsers.py:132`、`:360`、`:461`、`:588`、`:667`、`:697`、`:746`、`:800`、`:892` | `test_parsers.py` 未捕获 `subprocess.TimeoutExpired`，且多个阶段只捕获 `AssertionError` | 已修复 |
| FREE-9-33 | 低 | `scripts/test_parsers.py:610`、`:647`、`:706`、`:828-888`、`:123`、`:341-344`、`:574-577` | `test_parsers.py` 测试卫生：全局状态未恢复、文件句柄未关、随机端口、`_n_prox>255`、`mailtm` 模块污染 | 已修复 |
| FREE-9-34 | 低 | `scripts/test_parsers.py` 全文（无相关用例） | `test_parsers.py` 未覆盖 config/crawl/vpngate 状态与 CSV/镜像解析 | 已修复 |
| FREE-10-01 | 高 | `collector/Discover/TelegramCollector.cs:431-440` | Telegram `<pre>/<code>` 块删除全部空白，把多条 URI 合并成一条损坏 URI | 已修复 |
| FREE-10-02 | 高 | `collector/core/NodeParser.cs:747-762` | `TryDecodeBase64` 在补齐前未去除内部空白，换行包裹的 Base64 订阅解码失败 | 已修复 |
| FREE-10-03 | 中 | `collector/core/NodeParser.cs:103-118`；`collector/Discover/TelegramCollector.cs:443-450` | `SplitNodeLines` 不校验 host:port，Telegram 换行 URI 会额外产出截断垃圾节点 | 已修复 |
| FREE-10-04 | 中 | `collector/Discover/TelegramCollector.cs:131-137`、`551-553` | `IsAllowedTgSubUrl` 的 `.js` 误杀 `.json` 订阅，`x.com` 误杀含该子串的主机 | 已修复 |
| FREE-10-05 | 中 | `collector/Discover/TelegramCollector.cs:794`（分页循环）、`839-860` | `FetchAllAsync` 分页循环内 404/429 直接 `return`，丢弃已抓页面并误标频道失败 | 已修复 |
| FREE-10-06 | 中 | `collector/core/SubscriptionFinder.cs:100-106`、`141`、`183` | L2 失败的已知链接会阻止 L3/L4 重试同一路径 | 已修复 |
| FREE-10-07 | 中 | `collector/core/NodeParser.cs:50-73`、`140-308` | `CountNodes` 与 `SplitNodeLines` 对 Clash YAML 口径不一致，导致“发现有效、合并失败” | 已修复 |
| FREE-10-08 | 中 | `collector/Discover/TelegramCollector.cs:1013-1019`；`collector/Discover/Program.cs:858-912` | TG 频道统计只遍历有节点的频道，0 节点频道永不累计 `ZeroNewStreak`/冷却 | 已修复 |
| FREE-10-09 | 中 | `collector/Discover/Program.cs:72`、`365-372` | `LoadRegistry` 反序列化后 `TgChannels` 丢失 `OrdinalIgnoreCase` 比较器 | 已修复 |
| FREE-10-10 | 中 | `collector/core/NodeParser.cs:583`（`IsCleanNodeUri`）、`688`（`GetDedupKey`） | 旧版 `ss://base64(...)` 在 `/` 处截断，含 `/` 的标准 Base64 凭据失效 | 已修复 |
| FREE-10-11 | 中 | `collector/core/NodeParser.cs:397`（`alter_id`），以及 `323-326`、`335`、`341-345`、`351-356`、`361-362`、`369`、`380`、`382`、`395`、`398`、`411`、`418-419`、`426` | `ExtractSingboxUris` 对非数字/非字符串字段直接 `GetInt32`/`GetString`，异常会中止后续所有 outbound | 已修复 |
| FREE-10-12 | 中 | `collector/Discover/TelegramCollector.cs:556-585` | `IsPublicIpAddress` 未覆盖 IPv4 嵌入型 IPv6 地址，存在 SSRF 策略绕过面 | 已修复 |
| FREE-10-13 | 中 | `collector/Discover/TelegramCollector.cs:622-658`（`SendAsync` L630，读取循环 L643-654） | `FetchSafeTextAsync` 使用 `ResponseHeadersRead`，响应体读取不受 `HttpClient.Timeout` 约束 | 已修复 |
| FREE-10-14 | 低 | `collector/Discover/TelegramCollector.cs:599-608` | `CreateSafeHttpClient` 只连接 DNS 返回的第一个地址，无回退 | 已修复 |
| FREE-10-15 | 低 | `collector/core/NodeParser.cs:55-59`、`87-127`、`140-150` | `CountNodes` 的 24MB 上限在 `SplitNodeLines` 之后，无法保护 YAML/Base64 解析 | 已修复 |
| FREE-10-16 | 低 | `collector/core/FeatureLibrary.cs:72-86`；调用点 `collector/Discover/Program.cs:258`、`324` | `FeatureLibrary` 读取损坏的 `features.json` 会抛异常并中止整轮发现 | 已修复 |
| FREE-10-17 | 低 | `collector/core/KnownRepoLoader.cs:33-53`；`collector/core/DiscoveryEngine.cs:149` | `KnownRepoLoader` 缺少/损坏 `known_repos.json` 时异常冒泡，导致所有仓库分析失败 | 已修复 |
| FREE-10-18 | 低 | `collector/core/GitHubService.cs:215-218` | `TestProxyLatencyAsync` 把超时归类为“取消”(-1) | 已修复 |
| FREE-10-19 | 低 | `collector/core/GitHubService.cs:300-305`、`394-395` | `BuildProxiedUrl` 对含 `/` 的分支名生成错误的 jsDelivr URL | 已修复 |
| FREE-10-20 | 低 | `collector/core/NodeParser.cs:465-469` | `NormalizeQuery` 的 insecure 值只认 4 种写法，大小写/别名处理不全 | 已修复 |
| FREE-10-21 | 低 | `collector/core/NodeParser.cs:163-184`、`186-193`、`165`、`168` | `ExtractClashUris` 对 `httpupgrade`/`xhttp`、`ss` 插件、`alpn` 多值、空 `servername` 处理不完整 | 已修复 |
| FREE-10-22 | 低 | `collector/core/NodeParser.cs:191-192`、`364-365` | 生成的 `ss://` userinfo 使用标准 Base64 未做 URL-safe/转义，`/` 可能破坏 URI | 已修复 |
| FREE-10-23 | 低 | `collector/Discover/TelegramCollector.cs:147-149`、`415-427` | `MsgTextBlockRegex` 非贪婪匹配到第一个 `</div>`，嵌套 div 会截断消息正文 | 已修复 |
| FREE-10-24 | 低 | `collector/Discover/TelegramCollector.cs:179-181`、`510-528` | `ExtractSubUrls` 漏掉仅存在于 `<a href>` 的链接，且未裁剪尾部 `}` | 已修复 |
| FREE-10-25 | 低 | `collector/Discover/TelegramCollector.cs:30-40`、`1028-1030`；`collector/Discover/Program.cs`（无 `RoundStats` 引用） | `TgChannelRoundStat.UniqueNew` 恒为 0，`RoundStats` 在 Program 中未被消费 | 已修复 |
| FREE-10-26 | 低 | `collector/Discover/TelegramCollector.cs:26`、`252-263`、`279`、`314` | `SyncSeeds` 把种子频道标为 `Source = "search"`，且会把冷却后降级的 builtin candidate 直接提升为 active | 已修复 |
| FREE-10-27 | 低 | `collector/Discover/CollectorState.cs:63-81`、`147` | `CollectorStateStore` 损坏状态静默重置，`FinishRun` 随后覆盖原文件 | 已修复 |
| FREE-10-28 | 低 | `collector/core/AtomicFile.cs:17-28` | `AtomicFile.Write` 使用固定 `.tmp` 文件名，多进程/多实例并发写同一路径会竞争 | 已修复 |
| FREE-10-29 | 低 | `collector/core/GitHubService.cs:145-153`；`collector/core/CoreJsonContext.cs:5-8`；`collector/core/Models.cs:101` | `GetRecentCommitsAsync` 使用反射 JSON 序列化，与 `CoreJsonContext` 的 AOT/裁剪声明不一致 | 已修复 |
| FREE-10-30 | 低 | `collector/core/DiscoveryEngine.cs:97`、`149` | `DiscoveryEngine.AnalyzeAsync` 重试 catch 过滤过窄，部分异常直接隔离仓库不重试 | 已修复 |
| FREE-10-31 | 低 | `collector/core/GitHubAnalyzer.cs:74-84`、`67-70` | `CountDistinctDays` 使用本地时区/默认解析，`IsBotCommit` 的 `"action"` 子串易误判 | 已修复 |
| FREE-10-32 | 低 | `collector/core/SubscriptionFinder.cs:282-308` | `ParseReadmeLinks` 串行下载最多 60 个 README 链接，拖慢单仓库分析 | 已修复 |
| FREE-10-33 | 低 | `collector/core/SubscriptionFinder.cs:62`、`148`、`190`、`297`、`211-212` | `content.Length < 50` 会跳过短小但有效的订阅；L4 `KnownSubPaths` 未去重 | 已修复 |
| FREE-10-34 | 低 | `collector/core/FeatureLibrary.cs:174`、`195`、`236`；`collector/core/SubscriptionFinder.cs:315`、`326` | `RepoClassifier`/`SubscriptionFinder` 使用文化敏感的 `ToLower()`，土耳其语等区域可能误匹配 | 已修复 |
| FREE-10-35 | 低 | `collector/Discover/Program.cs:155`、`171`、`178`、`185`；`collector/core/GitHubService.cs:72` | `Program.RunAsync` 对状态/环境变量边界值缺少防护 | 已修复 |
| FREE-10-36 | 低 | `collector/Discover/Program.cs:715-721`、`757-763` | `ExtractMetaSubUrls` 在持有 `metaGate` 时做 2MB 正则扫描，串行化并发下载 | 已修复 |
| FREE-10-37 | 低 | `collector/core/SubscriptionFinder.cs:35-39`；`collector/Discover/Program.cs:163` | `contentCache` 只限制条目数与单条大小，没有总字节上限 | 已修复 |
| FREE-10-38 | 低 | `collector/Discover/Program.cs:35-36`、`103-108` | `Program.Log` 的静态 `Entries` 列表只写不读，长期运行无界增长 | 已修复 |
| FREE-10-39 | 低 | `collector/Discover/Program.cs:775-776`、`822-826` | `tgKnownSubs` 成功判定依赖 `nextSourceCache`，超过 20000 行的源会漏计成功 | 已修复 |
| FREE-10-40 | 低 | `collector/Discover/Program.cs:957-985` | `SaveRegistry`/`SaveSourceCache` 先于输出文件写入，输出失败时状态与产物不一致 | 已修复 |
| FREE-10-41 | 低 | `collector/Discover/TelegramCollector.cs:741-742`、`904-905`、`910-920`、`1071` | 若干并发计数检查非原子，可能轻微超出上限 | 已修复 |
| FREE-10-42 | 低 | `collector/Discover/TelegramCollector.cs:339-341`、`306-310` | `SelectRoundTargets` 冷却到期判断对 `LastFailEpoch/LastOkEpoch == 0` 会立即就绪；`PrunePools` 不降级 builtin active | 已修复 |
| FREE-10-43 | 低 | `collector/Discover/TelegramCollector.cs:167-169`、`183-185` | 正则依赖精确 `class` 属性，Telegram 页面加类名时提取失效 | 已修复 |
| FREE-10-44 | 低 | `collector/Discover/TelegramCollector.cs:851-860` | 429 分支不增加 `FailStreak`，持续 429 的频道不会被冷却 | 已修复 |
| FREE-10-45 | 低 | `collector/Discover/TelegramCollector.cs:415-425`、`443-450` | `ExtractMessageNodes` 兜底与 step 2 的边界行为 | 已修复 |
| FREE-11-01 | 中 | `web/functions/api/summary.js:30,56-60`；`web/vite.config.ts:125,142-146`；`web/src/components/PipelineBanner.tsx:104-107`；`web/src/components/OverviewView.tsx:33 | [置信度：高] `summary.js` 的 `pnh` 指标查找已失效，`rawCount` 恒为 0、`ok` 恒为 true | 已修复 |
| FREE-11-02 | 中 | `web/functions/api/summary.js:15,32-34,39,66`；`web/src/types.ts:28`；`web/src/App.tsx`（无 `degraded` 消费）；`web/src/components/OverviewView.tsx` / `PipelineBanner.t | [置信度：高] README 拉取失败但 health 成功时返回 200 空表，前端不展示 `degraded`，页面显示 0 节点且无告警 | 已修复 |
| FREE-11-03 | 中 | `web/functions/sub/[[path]].js:52-54`；`web/src/lib/constants.ts:60`；`web/vite.config.ts:231-233`；`README.md:217` | [置信度：高] 生产网关国家正则 `[A-Z]{2}` 拒绝 `OTHER`，`/sub/country/OTHER.*` 返回 404 | 已修复 |
| FREE-11-04 | 中 | `web/src/lib/constants.ts:38-62,64-72`；调用方 `web/src/components/OverviewView.tsx:74-82`、`web/src/components/CommandPalette.tsx:62-66`、`web/src/components/Subscri | [置信度：高] `buildSubUrl` 在非 `all` 分类且 `row` 为 null 时返回站点根/空路径；`country` 的 `ALL` 会误走机场路径 | 已修复 |
| FREE-11-05 | 中 | `web/functions/_shared.js:15-21,45,68`；`web/src/lib/api.ts:3`；`web/functions/api/summary.js:5-12`；`web/functions/api/pool.js:18` | [置信度：高] `fetchAirportPoolText` 最坏 16s（8s release + 8s raw），超过前端 15s 超时 | 已修复 |
| FREE-11-06 | 低 | `web/README.md:13-19`；`web/src/lib/constants.ts:3,25-29,69-72`；`web/functions/_shared.js:3-5` | [置信度：高] README 只写 `GH_OWNER`，前端实际读构建期 `VITE_GH_OWNER`，改 owner 后前端链接仍指向 `krisxu23` | 已修复 |
| FREE-11-07 | 低 | `web/src/components/SourcesView.tsx:42-44,179-181` | [置信度：高] `SourcesView` 请求失败时把 `keyProtected` 置 false，误显示“已解锁”；切 tab 时复用旧 `poolData` | 已修复 |
| FREE-11-08 | 低 | `web/functions/api/pool.js:13`；`web/functions/sub/[[path]].js:50` | [置信度：高] 普通对象映射未做原型键防护：`pool.js` 的 `FILE_MAP[tab]` 与 `[[path]].js` 的 `STATIC_MAP[rel]` | 已修复 |
| FREE-11-09 | 低 | `web/functions/_shared.js:89-97` | [置信度：高] `maskUrl` 对短路径不脱敏、对长路径只截前 12 字符，路径中的 token 可能泄露 | 已修复 |
| FREE-11-10 | 低 | `web/functions/_shared.js:48,84` | [置信度：高] `fetchUpstreamText` 的 `caches?.default` 在非 Worker 环境抛 ReferenceError；`cache.put` 未捕获异常 | 已修复 |
| FREE-11-11 | 低 | `web/functions/api/summary.js:17-22,30,32,62,70-71` | [置信度：高] `summary.js` 对 `sources_health.json` 结构校验不足，畸形 JSON 可致 500 或误判 200 | 已修复 |
| FREE-11-12 | 低 | `web/functions/_shared.js:130-134`；重复实现 `web/vite.config.ts:41-45` | [置信度：高] `parseReadmeTables` 用 `filter(Boolean)` 会因空单元格错列/丢行；计数只取首段数字 | 已修复 |
| FREE-11-13 | 低 | `web/src/components/OverviewView.tsx:86`、`PipelineBanner.tsx:22`、`SubscriptionsView.tsx:94`、`CommandPalette.tsx:49`、`QrModal.tsx:24`、`GuideView.tsx:13` | [置信度：高] 6 处 `navigator.clipboard.writeText` 未捕获异常（R2 低优先观察遗留） | 已修复 |
| FREE-11-14 | 低 | `web/src/App.tsx:50-52,61-70,72-77,86-94,232-238` | [置信度：高] `App.tsx` 若干健壮性/交互边角 | 已修复 |
| FREE-11-15 | 低 | `web/src/components/AnimatedNumber.tsx:12-38` | [置信度：高] `AnimatedNumber` 动画被打断时从旧值重新开始；`duration=0` 产生 NaN | 已修复 |
| FREE-11-16 | 低 | `web/src/lib/constants.ts:87-94`；`web/src/components/GuideView.tsx:46` | [置信度：高] 前端流程文案仍写“10 分片/10 台 Runner”，与 14 分片及 merge 实际阶段不符（R2-06 第 2 条遗留） | 已修复 |
| FREE-11-17 | 低 | `web/src/components/Sidebar.tsx:96` | [置信度：高] 侧栏调度文案 `update 1h · airport 24h · CD` 可能与实际调度不一致（R2 低优先观察遗留） | 已修复 |
| FREE-11-18 | 低 | `web/functions/api/preview.js:11-20`；`web/vite.config.ts:81-94,198-217` | [置信度：高] `preview.js` 拉取完整 YAML 后只取前 64KB；`- name:` 正则会匹配到 `proxy-groups` | 已修复 |
| FREE-11-19 | 低 | `web/vite.config.ts:12-94,161-196,220-248` | [置信度：高] `vite.config.ts` 本地预览与生产 Functions 行为分叉且代码重复（R1 B5 / R2 低优先观察遗留） | 已修复 |
| FREE-11-20 | 低 | `web/src/components/SourcesView.tsx:61,290` | [置信度：高] `SourcesView` 直接调用 `s.raw_count.toLocaleString()` 与 `s.url.toLowerCase()`，字段缺失会崩溃 | 已修复 |
| FREE-11-21 | 低 | `web/functions/api/summary.js:62`；`web/src/components/SourcesView.tsx:60-67` | [置信度：高] `summary.js` 将 `sources` 截断为 140 条但无提示，前端搜索只覆盖前 140 条 | 已修复 |
| FREE-11-22 | 低 | `web/README.md:18`；`web/functions/_shared.js:41` | [置信度：高] `web/README.md` 的 SUB_KEY 说明只提 `?key=`，未提 `X-Sub-Key` 请求头 | 已修复 |
| FREE-12-01 | 高 | `.github/workflows/airport.yml:33-72`（discover）、`:74-125`（collect-shard）、`:165-174`（仅 merge 有回读）；`airport/subscribe/collect.py:130-139, 206-220`。 | R2-02 修复不完整：airport discover/collect-shard 仍读冻结的仓库快照 | 已修复 |
| FREE-12-02 | 高 | `.github/workflows/airport.yml:172-174`；`airport/subscribe/merge_shards.py:284-293, 353-362, 410-412`。 | R2-02 修复无效：`valid-domains.txt` 回读后从未被 `merge_shards.py` 读取 | 已修复 |
| FREE-12-03 | 中 | `.github/workflows/airport.yml:165-174, 180-213`；`.github/workflows/update.yml:35-46, 82-131`。 | Release 状态回读失败被静默吞掉，随后 `--clobber` 覆盖 Release 状态 | 已修复 |
| FREE-12-04 | 中 | `.github/workflows/sync-myclash.yml:30-31, 125-129`；`scripts/requirements.txt:1-4`；`airport/requirements.txt:1-3`；`scripts/test_parsers.py:959`；`airport/subscri | `sync-myclash.yml` 校验步骤缺 `tqdm` 依赖（PR #6 阶段 13 回归） | 已修复 |
| FREE-12-05 | 中 | `.github/workflows/sync-myclash.yml:81-104`。 | `sync-myclash.yml` 下载 raw.githubusercontent.com 时携带 `GITHUB_TOKEN`，跨仓库可能 404 | 已修复 |
| FREE-12-06 | 中 | `.github/workflows/airport.yml:74-76, 127-130`。 | `airport.yml` discover 失败会阻断 collect-shard/merge 整轮 | 已修复 |
| FREE-12-07 | 低 | `.github/workflows/airport.yml:97-102` vs `:149-155`。 | collect-shard 下载 discovered artifact 无容错 | 已修复 |
| FREE-12-08 | 低 | `.github/workflows/update.yml:82-140`。 | `update.yml` discover 的 collector-pools artifact 上传在 Persist 之后且无 `if: always()` | 已修复 |
| FREE-12-09 | 低 | `.github/workflows/update.yml:306-318`；`.github/workflows/sync-myclash.yml:144-155`。 | `update.yml` / `sync-myclash.yml` 重试循环中 `git fetch origin main` 未容错 | 已修复 |
| FREE-12-10 | 低 | `.gitignore:1-22`；`airport/subscribe/merge_shards.py:423-437`；`airport/subscribe/clash.py:35`；`airport/subscribe/subconverter.py:151-168`；`scripts/main_v2.py:10 | `.gitignore` 仍缺若干生成物条目 | 已修复 |
| FREE-12-11 | 低 | `README.md:225`；`scripts/main_v2.py:404-433, 4976-4982`。 | README 阿尔巴尼亚行缺本地化名称且归入“其他地区” | 已修复 |
| FREE-12-12 | 低 | `.github/workflows/update.yml:274-276`；`scripts/main_v2.py:145, 6411`。 | `update.yml` merge 设置 `FREESUB_TIME_BUDGET_SEC` 但 merge 路径不使用 | 已修复 |
| FREE-12-13 | 低 | `.github/workflows/update.yml:189, 221, 241, 275`；`scripts/main_v2.py:168, 6411`。 | probe/merge 软预算与 job timeout 余量偏紧 | 已修复 |
| FREE-12-14 | 低 | `.github/workflows/update.yml:330-369`。 | jsDelivr purge 串行无总预算，失败在 commit 后仍让整轮失败 | 已修复 |
| FREE-12-15 | 低 | `.github/workflows/airport.yml:54-60`。 | `airport.yml` 的 `pages` 输入无上限 | 已修复 |
| FREE-12-16 | 低 | `.github/workflows/cleanup-runs.yml:58-69`。 | `cleanup-runs.yml` 删除失败仍退出 0 | 已修复 |
| FREE-24-N01 | 中 | `scripts/main_v2.py:622-649`（关键 642–644）、`:1935`、`:1978` | `http_get` deadline 在 `iter_content` chunk 累积期间失效，慢滴流源仍可拖过预算并阻塞进程退出 | 已修复 |
| FREE-24-N02 | 低 | `scripts/main_v2.py:579-596` | `_gunzip_limited` 只解压 gzip 第一个 member，多 member gzip 静默截断 | 已修复 |
| FREE-24-N03 | 低 | `scripts/main_v2.py:1047-1051`、`:1063`、`:1074` | `_safe_int_field` 未捕获 `OverflowError`，`"inf"`/`"1e309"` 抛异常 | 已修复 |
| FREE-24-N04 | 低 | `scripts/main_v2.py:1062`、`:1071`、`:1082-1089` | `parse_vmess` 对 null/空白字段处理不当 | 已修复 |
| FREE-24-N05 | 低 | `scripts/main_v2.py:548`、`:2402` | `parsed.port or default` 把端口 0 当默认端口；socks5 无端口默认 80 | 已修复 |
| FREE-24-N06 | 低 | `scripts/main_v2.py:800-809`、`:864-865` | `_install_concord_exe` 对已存在的旧/半截 archive 不重试下载 | 已修复 |
| FREE-24-N07 | 低 | `scripts/main_v2.py:2164-2191`、`:904-914` | `_load_extra_residential_asns` 空文件缓存与坏 JSON 不删除 | 已修复 |
| FREE-24-N08 | 低 | `scripts/main_v2.py:1662`、`:1752`、`:1827` | `_discover_directory_source_urls` 未受 `fetch_deadline` 约束 | 已修复 |
| FREE-24-N09 | 低 | `scripts/main_v2.py:2045-2051`、`:2069-2079`、`:2141-2152` | DNS 缓存无容量上限，系统 DNS 兜底每次新建线程 | 已修复 |
| FREE-24-N10 | 低 | `scripts/main_v2.py:1414-1416` | `_clash_transport_to_query` 对缺 service name 的 grpc 节点退化为 tcp | 已修复 |
| FREE-24-N11 | 低 | `scripts/main_v2.py:1469-1471`、`:1482-1498`、`:1499-1535`、`:1562-1570`、`:1292-1314` | Clash YAML 转换仍丢部分字段 | 已修复 |
| FREE-24-N12 | 低 | `scripts/main_v2.py:1229-1231` | `parse_hysteria2` 保留 `obfs` 原始大小写 | 已修复 |
| FREE-24-N13 | 低 | `scripts/main_v2.py:1319` | `parse_ssh` userinfo 仍排除 `/` 和 `?` | 已修复 |
| FREE-24-N14 | 低 | `scripts/main_v2.py:1719-1722` | 本地 collector 文本模式按字符限长，字节上限不精确 | 已修复 |
| FREE-24-N15 | 低 | `scripts/main_v2.py:2380-2391` | `_alloc_socks_port` 清空集合与 64 次冲突兜底 | 已修复 |
| FREE-24-N16 | 低 | `scripts/main_v2.py:1991-1998`；关联 `scripts/vpngate_source.py:182-199` | VPN Gate 预算仍可能超出剩余时间约一倍 | 已修复 |
| FREE-25-N01 | 低 | `scripts/main_v2.py:4340–4353`（`probe_top_nodes_speed._run_speed_batch`）、`4548–4559`（`probe_nodes_ippure._run_ippure_batch`）、`4657–4668`（`probe_residential_ai_u | 测速/IPPure/AI 批处理缺少 `proc.poll()` 早退检查，Concord 端口就绪后退出时整批失败且不二分 | 已修复 |
| FREE-25-N02 | 低 | `scripts/main_v2.py:2961–2975` | `test_batch_nodes` 在 poll 检查后进程退出仍静默丢批（FREE-4-08 残留竞态） | 已修复 |
| FREE-25-N03 | 低 | `scripts/main_v2.py:1097–1102`（`parse_vmess` ws 分支）；对照 `_parse_transport` L972–991 | `parse_vmess` WS 路径未剥离 `?ed=` / 未设置 `max_early_data`（FREE-4-11 vmess 残留） | 已修复 |
| FREE-25-N04 | 低 | `scripts/main_v2.py:3282–3287`（读取）、`3302`（写入） | `get_rdns` 缓存 `ttl` 字段未做类型校验，损坏缓存会抛 TypeError | 已修复 |
| FREE-25-N05 | 低 | `scripts/main_v2.py:4587–4605`（`_run_ippure_batch`）、`4732–4734`（`_run_ai_batch`）、`4403–4408`（`_run_speed_batch`） | IPPure/AI/测速二分回退会重跑同批已处理节点，IPPure 统计重复计数 | 已修复 |
| FREE-26-N01 | 中 | `scripts/main_v2.py:6048-6064`、`5958-5975`；`export_all` L4846、L4860 | 门禁把合法的空 `residential.txt` / `airport.txt` 判错，0 家宽或 0 机场节点时整轮发布被中止（新回归） | 已修复 |
| FREE-26-N02 | 低 | `scripts/main_v2.py:6048-6064`、`6082-6090`；`export_all` L4868–4884；`outbound_to_v2ray_link` L3620–3631 | 新数量一致性校验对无分享链接协议（openvpn/ssh/snell）误报 | 已修复 |
| FREE-26-N03 | 低 | `scripts/main_v2.py:6048-6064` | TXT 非空但对应 YAML 缺失时门禁不报错（FREE-5-04 修复不完整） | 已修复 |
| FREE-26-N04 | 低 | `scripts/main_v2.py:6895-6908`、`6914`、`6974` | `run_stage_merge` 对 meta 字段类型缺少防御，非数字字段导致状态停留 `running` | 已修复 |
| FREE-26-N05 | 低 | `scripts/main_v2.py:6858-7116` | `run_stage_merge` 主体无兜底 `try/except`，非预期异常状态停留 `running` | 已修复 |
| FREE-26-N06 | 低 | `scripts/main_v2.py:6141`；`load_residential_state` L6097–6119 | `update_residential_state` 对 `alive_count` 非数字值未防御，崩溃发生在导出之后 | 已修复 |
| FREE-26-N07 | 低 | `scripts/main_v2.py:4909`、`4924`、`4937` | `export_all` 对缺 `country` 键节点仍 `KeyError`，单节点隔离不完整 | 已修复 |
| FREE-26-N08 | 低 | `scripts/main_v2.py:6819-6822`、`179-184` | probe 预算 clamp 在 `deadline_ts` 为 None 或 budget ≤ reserve 时失效 | 已修复 |
| FREE-26-N09 | 低 | `scripts/main_v2.py:7007-7010`、`179-184` | merge 预算 ≤ 后处理预留时 `merge_deadline_ts` 变为不限时 | 已修复 |
| FREE-26-N10 | 低 | `scripts/main_v2.py:6914`、`6974`、`529` | 分片成功率阈值向下取整，14 片时 9 片（64.3%）仍放行 | 已修复 |
| FREE-26-N11 | 低 | `scripts/main_v2.py:6419`、`6465-6469` | `main()` 在写 `e2e_test_report.json` 之前写 `status=ok` | 已修复 |
| FREE-26-N12 | 低 | `scripts/main_v2.py:6584-6655`、`6785-6856` | prepare/probe 无外层异常兜底，probe 的 `running` 状态写入偏晚 | 已修复 |
| FREE-26-N13 | 低 | `scripts/main_v2.py:5999` | `verify_output_artifacts` 对 proxy-groups 的 `proxies` 非列表（如 null）抛 `TypeError` | 已修复 |
| FREE-27-N01 | 中 | `airport/subscribe/airport.py:489-499`、`airport/subscribe/airport.py:520-526`；`renewal.py:544-621`（PR #12 合并后） | `_plan_fetch_ok` 不能证明“无免费套餐”，瞬时失败/优惠码校验失败后重试成功仍写 14 天冷却（FREE-6-03 残留） | 已修复 |
| FREE-27-N02 | 低 | `airport/subscribe/collect.py:86-90`、`:525`、`:536-540`；`airport/subscribe/crawl/helpers.py:254-270, 290, 297, 306, 355-366` | collect.py 过滤仍以 `available` 为准，`connectable=False` 对 collect.py 无实际作用；瞬时 DNS/网络失败仍剔除订阅（FREE-7-02 在 collect.py 侧残留） | 已修复 |
| FREE-27-N03 | 低 | `airport/subscribe/collect.py:207, 230, 236, 466, 550`；`airport/subscribe/pool_helpers.py:133-152`（PR #12）；`airport/subscribe/merge_shards.py:326, 415, 446`（PR  | collect.py 的 blocked/valid 匹配用 `normalize_domain`（保留 scheme），与 PR #12 `merge_shards.py` 的 `domain_key`（去 scheme）不一致 | 已修复 |
| FREE-27-N04 | 低 | `airport/subscribe/airport.py:316-322`、`:623-627` | `get_register_require` 对字符串 `email_whitelist_suffix` 未 `strip()`，生成带空格的无效邮箱 | 已修复 |
| FREE-27-N05 | 低 | `airport/subscribe/mailtm.py:71-92` | `monitor_account` 首次 `get_messages` 失败时基线为空；无 id 提供商签名不稳定 | 已修复 |
| FREE-27-N06 | 低 | `airport/subscribe/collect.py:362-380`；`airport/subscribe/utils.py:351-363`（PR #12） | 非 `--skip` 路径 `utils.chmod(binpath)` 未捕获异常，clash 二进制缺失/chmod 失败时 aggregate 直接崩溃 | 已修复 |
| FREE-27-N07 | 低 | `airport/subscribe/discovery.py:741-759`；`airport/subscribe/airport.py:285-287` | `DomainValidator.validate` 在 `default=False` 后对畸形 URL 也返回 accepted=True | 已修复 |
| FREE-27-N08 | 低 | `airport/subscribe/airport.py:462-470` | `register` 重定向到新域名且新路径无 `/passport/auth/register` 标记/前缀为空时，`api_prefix` 保留旧值 | 已修复 |
| FREE-27-N09 | 低 | `airport/subscribe/mailtm.py:718-739` | `Emailnator._get_xsrf_token` 只要拿到任意 cookie + xsrf 就停止重试，不要求 `gmailnator_session` | 已修复 |
| FREE-28-N01 | 高 | PR #12 `airport/subscribe/urlvalidator.py`（已无 `SAFE_PORTS`）；PR #9 `airport/subscribe/crawl/helpers.py:201-235`（`from urlvalidator import SAFE_PORTS, isurl` 在 tr | PR #12 删除 `SAFE_PORTS` 导致 PR #9 `crawl/helpers.py` 的 DNS 失败保护静默失效 | 已修复 |
| FREE-28-N02 | 中 | `airport/subscribe/merge_shards.py:325-335` | `merge_shards._add_blocked` 在 scheme 切换时丢弃较新冷却日期 | 已修复 |
| FREE-28-N03 | 中 | `airport/subscribe/merge_shards.py:280-282` | `check_sub_health` 把瞬时 HTTP 协议错误判为永久 `check_error` | 已修复 |
| FREE-28-N04 | 中 | `airport/subscribe/pipeline.py:281-331`（`filepath = os.path.join(workspace, source_file)`、`converted = os.path.join(workspace, dest_file)`、`finally` 删除三者） | `pipeline.convert_proxies` 的 `finally` 清理可越界覆盖并删除工作区外文件 | 已修复 |
| FREE-28-N05 | 中 | `airport/subscribe/renewal.py:83-102`、`596`、`712`（以及 `598`、`714`、`720`、`629` 等布尔/数值字段） | `renewal._to_int`/`_to_float` 拒绝布尔值，JSON `renew: true` 被当成 False | 已修复 |
| FREE-28-N06 | 中 | PR #9 `airport/subscribe/collect.py:215-236`；PR #12 `airport/subscribe/merge_shards.py:412-428` | `collect.py` 仍按带 scheme 的 `normalize_domain` 匹配 blocked/valid（FREE-7-11 遗留） | 已修复 |
| FREE-28-N07 | 中 | PR #9 `airport/subscribe/collect.py:364,384,400`；PR #12 `airport/subscribe/clash.py:32,51-52` | `collect.py` 仍使用固定 7890/9090 端口（FREE-7-18 遗留） | 已修复 |
| FREE-28-N08 | 低 | PR #9 `airport/subscribe/discovery.py:250-280` | `discovery.probe_direct_sub_url` 把 DNS 失败当死链（FREE-7-02 遗留） | 已修复 |
| FREE-28-N09 | 低 | `airport/subscribe/pool_helpers.py:38-70`；`airport/subscribe/merge_shards.py:260-262`；`airport/requirements.txt` | `br` 响应在未安装 brotli 时被判 `decode_error` 永久剪除 | 已修复 |
| FREE-28-N10 | 低 | `airport/subscribe/pipeline.py:200-202`；`airport/subscribe/clash.py:81` | `pipeline.check_alive_proxies(skip=True)` 返回仍带 `sub`/`liveness` 的节点 | 已修复 |
| FREE-28-N11 | 低 | `airport/subscribe/utils.py:40-42,77-79,173-176` | `http_get`/`safe_urlopen`/重定向对 `dns_error` 放行，SSRF 守卫被削弱 | 已修复 |
| FREE-28-N12 | 低 | `airport/subscribe/merge_shards.py:274-277` | `check_sub_health` 把 `safe_urlopen` 的 SSRF blocked 当 transient_net | 已修复 |
| FREE-28-N13 | 低 | `airport/subscribe/tests/test_review_fixes.py:78` | `test_review_fixes.py` 的 `@test` 装饰器被 pytest 收集为测试并报错 | 已修复 |
| FREE-28-N14 | 低 | `airport/subscribe/clash.py:65`、`airport/subscribe/push.py:72`、`airport/subscribe/pipeline.py:286` | 新增原子写的临时文件名仅含 pid，同进程多线程可能冲突 | 已修复 |
| FREE-28-N15 | 低 | `airport/subscribe/renewal.py:113-120` | `renewal._is_retryable_network_error` 对 SSL 证书错误重试 | 已修复 |
| FREE-28-N16 | 低 | `airport/subscribe/merge_shards.py:125-130` | 非数字 `shard-*` 额外目录未计入 `extra_shards`/`partial_shards` | 已修复 |
| FREE-29-N01 | 中 | `airport/subscribe/utils.py:563-598`，核心 592-594 行使用 `parse_result.netloc` 重建 URL | `mask` 未剥离 URL userinfo，日志仍泄露账号密码 | 已修复 |
| FREE-29-N02 | 低 | `airport/subscribe/utils.py:578-590`、`552-555` | `mask`/`hide` 对长度 6 的 token 仍完整泄露 | 已修复 |
| FREE-29-N03 | 低 | `outbound/transport.py:278-281`、`outbound/snell.py:42-58`、`outbound/tls.py:82-92`、`outbound/sudoku.py:58-64` | 嵌套 opts 中的 null 字段仍会原样输出 | 已修复 |
| FREE-29-N04 | 低 | `outbound/tls.py:86-89`、`outbound/anytls.py:14-24`；对比 `outbound/shadowsocks.py:147-154` | AnyTLS `shadow-tls-opts.version` 无上限，且字符串 version 不归一化 | 已修复 |
| FREE-29-N05 | 低 | `outbound/vmess.py:81-87`；对比 `outbound/trojan.py:26-30` | `VmessVerifier` 非 mihomo 路径不校验/清理 `reality-opts`、`mkcp-opts`、`mekya-opts` | 已修复 |
| FREE-29-N06 | 低 | `airport/subscribe/utils.py:151-158`、`161-243` | `_decode_http_content` 忽略 Content-Type charset，Big5/Shift_JIS/UTF-16 误解码 | 已修复 |
| FREE-29-N07 | 低 | `airport/subscribe/utils.py:449-465` | `isb64encode` 接受畸形 padding 字符串 | 已修复 |
| FREE-29-N08 | 低 | `airport/subscribe/utils.py:422-447`；调用方 `collect.py:465/467/549/553`、`merge_shards.py:477-480` | `write_file` 空列表改为写空文件，调用方未判空可能清空已有状态文件 | 已修复 |
| FREE-29-N09 | 低 | `airport/subscribe/executable.py:6-32`；调用方 `airport/subscribe/collect.py:289` | `which_bin` 改为抛 RuntimeError 后，PR #9 `collect.py:289` 未捕获 | 已修复 |
| FREE-29-N10 | 低 | `outbound/vpn.py:77-91` | `OpenVPNVerifier` 大小写校验通过但不归一化输出 | 已修复 |
| FREE-29-N11 | 低 | `outbound/common.py:251-265`；调用方 `outbound/hysteria.py:39-41` | `ensure_number` 对整数字段接受非整数浮点 | 已修复 |
| FREE-29-N12 | 低 | `airport/subscribe/utils.py:49-67` | `_build_safe_opener` 缓存键使用 `id(context)`，临时 context 回收后可能命中旧 opener | 已修复 |
| FREE-30-N01 | 高 | `airport/subscribe/crawl/helpers.py:319`（`content = raw.decode("utf-8")`）；相关 `helpers.py:456-546` `_read_subscription_body`（`verdict == "yes"` 时直接返回 `bytes(buf) | `check_status` 在 `_read_subscription_body` 后仍严格 UTF-8 解码整段 `raw`，8192 字节分块边界切到多字节字符时合法订阅被判过期（FREE-9-02 残留） | 已修复 |
| FREE-30-N02 | 中 | `airport/subscribe/crawl/helpers.py:326-327`（`if utils.isb64encode(content): return is_expired(...)`）；相关 `helpers.py:594-610` `_looks_like_subscription` base64  | `check_status` 的 `isb64encode` 短路绕过已收紧的 base64 内容校验，标准 base64 错误页仍被判可用（FREE-9-03 残留） | 已修复 |
| FREE-30-N03 | 低 | `scripts/vpngate_source.py:112-116` `_pick`；`:147-172` `_parse_mirror_json` | `vpngate_source._pick` 在首选键为空字符串时不回退备用键，镜像 JSON 行被丢弃（FREE-9-19 修复引入的回归） | 已修复 |
| FREE-30-N04 | 低 | `airport/subscribe/crawl/helpers.py:507`（`chunk = decompressor.decompress(chunk)`） | `_read_subscription_body` gzip 解压未限制单次输出长度（FREE-9-13 修复引入） | 已修复 |
| FREE-30-N05 | 低 | `airport/subscribe/crawl/helpers.py:594-610`（decoded 校验只匹配协议 URI / Clash YAML / sing-box JSON） | `_looks_like_subscription` 的 base64 解码校验未识别 Surge/Loon/Quantumult 段，URL-safe base64 Surge 订阅被判不可用（FREE-9-03 残留） | 已修复 |
| FREE-30-N06 | 低 | `scripts/test_parsers.py:118-142`（阶段1 循环内 `assert ob["server"] == ...`、`assert ob.get("server_ports")`、IPv6 断言等）；阶段1 无 try/except（首个 `except` 在 L203 阶段6） | `test_parsers.py` 阶段1 裸断言未包 try/except，解析回归会直接崩溃并丢失后续阶段与 FAIL 汇总 | 已修复 |
| FREE-30-N07 | 低 | `airport/subscribe/crawl/helpers.py:201-245` `_is_dns_resolution_failure`（L228 `socket.getaddrinfo`）；`helpers.py:278-289` `check_status` 调用 | `_is_dns_resolution_failure` 在 `is_safe_public_url` 已 DNS 失败后再次同步 `getaddrinfo`（无超时），失败路径耗时翻倍（FREE-9-12 修复引入） | 已修复 |
| FREE-30-N08 | 低 | `airport/subscribe/config/parse.py:109-115`（`value = float(node.value)`） | `ObjectNode.number` 对超大 JSON 整数 `float()` 抛 OverflowError 而非 ParseError | 已修复 |
| FREE-31-N01 | 高 | `collector/Discover/TelegramCollector.cs:481-523`（关键判定 L501-510） | `AddCodeBlockUris` 续行判定在“首行已结构完整 + 续行不以 `&`/`?`/`#` 开头”时截断换行 URI（FREE-10-01 修复引入的回归） | 已修复 |
| FREE-31-N02 | 中 | `collector/Discover/TelegramCollector.cs:546-560`；`collector/core/NodeParser.cs:94-109` | `ExtractMessageNodes` step 2 对原始 `<pre>` 文本再次解析，产出截断首行 URI 重复节点（FREE-10-03 残留） | 已修复 |
| FREE-31-N03 | 中 | `collector/core/NodeParser.cs:94-109`、`568-634`；`collector/Discover/TelegramCollector.cs:546-560` | `SplitNodeLines` step 2 对以协议开头的整行不做拆分/截断，多 URI 同行或尾随文字会生成拼接垃圾节点 | 已修复 |
| FREE-31-N04 | 中 | `collector/Discover/TelegramCollector.cs:947-984`（内层重试）、`1191-1205`（外层 catch） | `FetchAllAsync` 分页 `page > 0` 的网络异常（重试后）仍丢弃已抓页面并累加 `FailStreak` | 已修复 |
| FREE-31-N05 | 低 | `collector/Discover/TelegramCollector.cs:701-716`（关键 L714） | `IsPublicIpAddress` 的 `2001:10::/28` ORCHID 检查只覆盖 `/32`，且未覆盖其他特殊 IPv6 段 | 已修复 |
| FREE-31-N06 | 低 | `collector/Discover/Program.cs:394`（`SaveRegistry`）、`470`（`SaveSourceCache`）、`519`（`SaveSeenKeysAsync`）、`534`（`WriteGzipLinesAsync`） | `Program.cs` 的输出/状态写入器仍使用固定 `.tmp` 文件名，并发实例可能互相覆盖 | 已修复 |
| FREE-31-N07 | 低 | `collector/core/GitHubAnalyzer.cs:62-72`（L67 `botKeys`、L70 `msg.Contains("cron")`） | `IsBotCommit` 仍用裸 `"cron"` 子串匹配作者名/登录名/提交信息，人类作者可能被误判为 bot | 已修复 |
| FREE-31-N08 | 低 | `collector/core/SubscriptionFinder.cs:28-60`；`collector/Discover/Program.cs:705` | `SubscriptionFinder` 静态缓存计数在 `contentCache.TryRemove` 后不回减，长驻宿主会逐渐禁用缓存 | 已修复 |
| FREE-31-N09 | 低 | `collector/Discover/CollectorState.cs:117-131` | `CollectorStateStore.FinishRun` 合并路径假设 `current.Repositories`/`r.Links` 非空，损坏状态可能 NRE | 已修复 |
| FREE-32-N01 | 低 | `web/functions/_shared.js:265-277`；`web/src/components/SourcesView.tsx:62-70,293-315` | `parseHealthPayload` 只校验 `sources` 是数组、不校验元素，`sources:[null]` 通过校验后 `SourcesView` 渲染崩溃 | 已修复 |
| FREE-32-N02 | 低 | `web/src/lib/constants.ts:25-29`；`web/src/components/GuideView.tsx:94-105` | `REPO_LINKS.pnh` 仍被 GuideView 渲染为 ProxyNodeHub 链接，与 FREE-11-01 新口径不一致 | 已修复 |
| FREE-32-N03 | 低 | `web/tests/web.test.mjs:27`；`web/package.json:11` | 新测试直接 `import` `.ts` 文件，依赖 Node 22.6+ 类型剥离，`package.json` 未声明 engines | 已修复 |
| FREE-32-N04 | 低 | `web/vite.config.ts:139,155-166,178-181`；`web/functions/api/pool.js:41-42`；`web/functions/api/preview.js:18-19` | dev 中间件与生产 Functions 在缺失文件状态码/缓存头上仍有分叉 | 已修复 |
| FREE-32-N05 | 低 | `web/src/lib/clipboard.ts:15-27` | `copyText` 降级路径在 `execCommand` 抛错时不移除临时 textarea | 已修复 |
| FREE-33-N01 | 低 | `.gitignore:9-10`；关联 PR #9 `airport/subscribe/collect.py:34-37,339,425`、`airport/subscribe/airport.py:109,949-950`；PR #12 `airport/subscribe/clash.py:220-221`、` | `.gitignore` 新增的 clash/subconverter 忽略路径错误，实际生成目录仍未被忽略 | 已修复 |
| FREE-33-N02 | 低 | `.github/workflows/update.yml:241-350`（merge-export 无 `airport-pool` 回读步骤）；关联 PR #11 `scripts/main_v2.py:5551-5565,5574-5577,5704,7059`。 | `update.yml` merge-export 未回读 `airport-pool` Release，README 与统计 SVG 的机场池计数仍读冻结仓库快照 | 已修复 |
| FREE-33-N03 | 低 | `.github/workflows/airport.yml:89-95`。 | `airport.yml` 的 `pages` 上限钳制对超长纯数字字符串失效 | 已修复 |
| FREE-33-N04 | 低 | PR #12 `airport/subscribe/merge_shards.py:97-145`；关联 `.github/workflows/airport.yml:205-228`（`Download all shards` `continue-on-error: true` + `shards/discovere | 4 个分片产物全部缺失但 `shards/discovered` 存在时，`merge_shards.py` 误报 `missing_shards=[]` | 已修复 |
| FREE-33-N05 | 低 | `.github/workflows/update.yml:200-228`。 | `update.yml` prepare 的 Release 回读对非 404 错误直接失败且无重试，瞬时 API 错误会中止整轮更新 | 已修复 |
| FREE-33-N06 | 低 | `config/myclash/concordConfigLite.yaml:483-485`；`config/myclash/mihomoConfigLite.yaml:510-512`。 | `config/myclash/*Lite.yaml` 中 `MATCH` 之后的 `NETWORK,UDP,REJECT` 规则不可达（上游模板行为） | 已修复 |

## 2026-12-29 复审新发现（133 条，状态：已修复，已直接推送到 main）

| 编号 | 级别 | 位置 | 问题 | 状态 |
| :--- | :---: | :--- | :--- | :---: |
| FREE-35-N01 | 中 | `scripts/main_v2.py:673-694`（`_gunzip_limited`）、`scripts/main_v2.py:696-708`（`_response_body_text`） | `_response_body_text` 的 `.gz` 明文回退失效：`_gunzip_limited` 对非 gzip 输入返回空字节，`except` 回退永不触发 | 已修复 |
| FREE-35-N02 | 中 | `scripts/main_v2.py:751`（`_set_response_timeout(r, rem)`）、`scripts/main_v2.py:643-649`（`_set_response_timeout`）、`scripts/main_v2.py:710-790`（`http_get`） | `http_get` 读取阶段把 socket 超时设为剩余 deadline，覆盖调用方 `timeout` | 已修复 |
| FREE-35-N03 | 中 | `scripts/main_v2.py:2613-2645`（`_release_reserved_ports` / `_alloc_socks_port`）；调用方 `scripts/main_v2.py:3162`（`test_single_node`）、`:3210`（`test_batch_nodes`）、`: | `_alloc_socks_port` 保留 socket 在早退/不支持协议路径泄漏，`_RESERVED_PORT_SOCKS` 无上限 | 已修复 |
| FREE-35-N04 | 低 | `scripts/main_v2.py:668-670` | `_is_collector_state_url` 仅做路径子串匹配，未绑定 host/仓库 | 已修复 |
| FREE-35-N05 | 低 | `scripts/main_v2.py:673-694` | `_gunzip_limited` 对截断 gzip 静默返回部分内容，对非 gzip 输入返回空字节 | 已修复 |
| FREE-35-N06 | 低 | `scripts/main_v2.py:984-987`（`_concord_version_core`）、`scripts/main_v2.py:990-1000`（`_verify_concord_exe`） | Concord 版本校验接受预发布后缀；`_verify_concord_exe` 只读首行且优先 stdout | 已修复 |
| FREE-35-N07 | 低 | `scripts/main_v2.py:531`（`ALLOWED_FETCH_PORTS`）、`:534-544`（`_allowed_fetch_ports`）、`:573`（`_is_safe_public_url` 端口校验） | `ALLOWED_FETCH_PORTS` 白名单缺少 Cloudflare HTTP 端口与自定义端口，机场订阅可能被 SSRF 守卫拒绝 | 已修复 |
| FREE-35-N08 | 低 | `scripts/main_v2.py:600-611`（`_response_socket`）、`:627-641`（`_assert_public_peer`） | `_assert_public_peer` 在无法提取 socket 时静默放行 | 已修复 |
| FREE-35-N09 | 低 | `scripts/main_v2.py:2414` | `_load_extra_residential_asns` 把布尔 `true` 当作 ASN 1 加入家宽集合 | 已修复 |
| FREE-35-N10 | 低 | `scripts/main_v2.py:1708-1709`（`_clash_yaml_to_uris` vmess 分支）；对照 `_clash_transport_to_query` `:1587-1590` | Clash vmess `network: http` 仅带 `h2-opts` 时不回退读取，host/path 丢失 | 已修复 |
| FREE-36-N01 | 中 | `scripts/main_v2.py:2613–2644`（`_release_reserved_ports` / `_alloc_socks_port`，根因）、`3133–3145`（`_start_mihomo` 唯一释放点）、`3162–3165`（`test_single_node`）、`3210–3214 | `_alloc_socks_port` 保留 socket 在未进入 `_start_mihomo` 的路径泄漏（昨日 FREE-30 修复引入的回归） | 已修复 |
| FREE-36-N02 | 中 | `scripts/main_v2.py:3850–3863`（`outbound_to_clash` shadowsocks plugin 分支）；解析侧 `1342–1351`（`_attach_ss_plugin`）。 | SIP002 `ss://...?plugin=obfs-local;obfs=http;obfs-host=...` 转 Clash 未映射为 mihomo 的 `plugin: obfs` + `plugin-opts: {mode, host}`，simple-obfs 节点测活/Clash 导出失效 | 已修复 |
| FREE-36-N03 | 中 | `scripts/main_v2.py:3710–3715`（第 4 步 ISP 名称关键词）；对照第 3b 步 `3700–3708` 与第 5 步 `3717–3723`。 | `classify_network_type` 第 4 步未检查 `BUSINESS_STATIC_PATTERNS`，非白名单 ASN 的商宽/固定 IP 被误判为 residential 70 | 已修复 |
| FREE-36-N04 | 低 | `scripts/main_v2.py:3732–3921`（`outbound_to_clash` 直接 `node["server"]`、`node["uuid"]`、`node["password"]`、`node["method"]`、`tls["reality"]["public_key"]`、`tls.ge | `outbound_to_clash` / `build_batch_test_config` 对畸形 outbound 直接抛 KeyError/AttributeError，调用点未隔离，可中断整轮测活或 merge | 已修复 |
| FREE-36-N05 | 低 | `scripts/main_v2.py:4772–4776`。 | `apply_ippure_info` 对非有限 `fraudScore`（NaN/Infinity）抛 ValueError | 已修复 |
| FREE-36-N06 | 低 | `scripts/main_v2.py:3386–3388`。 | `chain_retest` 对 `latency_ms=None` 的存活节点排序抛 TypeError | 已修复 |
| FREE-36-N07 | 低 | `scripts/main_v2.py:4583–4584`。 | `compute_node_score` 对非列表 `ai_tags` 抛 TypeError | 已修复 |
| FREE-36-N08 | 低 | `scripts/main_v2.py:3820–3845`（trojan）、`3864–3874`（hysteria2）、`3886–3893`（anytls）；`outbound_to_v2ray_link` `4072–4106`。 | `outbound_to_clash` trojan 丢 uTLS `client-fingerprint`；hysteria2/anytls 丢 `alpn`（Clash 与 v2ray 链接） | 已修复 |
| FREE-36-N09 | 低 | `scripts/main_v2.py:3961–3962`。 | `outbound_to_v2ray_link` vmess ws 在 path 已含 query 时追加 `?ed=` 生成双问号 | 已修复 |
| FREE-36-N10 | 低 | `scripts/main_v2.py:4022`。 | `outbound_to_v2ray_link` vless 的 uuid 未 percent-encode | 已修复 |
| FREE-36-N11 | 低 | `scripts/main_v2.py:4540–4544`（`_WEAK_SS_CIPHERS`）、`4559–4562`（shadowsocks 分支）。 | `assess_node_security` 弱加密黑名单漏 `chacha20-ietf` | 已修复 |
| FREE-36-N12 | 低 | `scripts/main_v2.py:4784–4786`（`apply_ippure_info` `targets = nodes[:1]`）、`4819–4962`（`probe_nodes_ippure`）、`4304–4313`（stage 1）、`4421–4427`（stage 2）。 | `probe_nodes_ippure` IP 不一致时同组仅首节点复核，单机模式其余同 exit_ip 家宽候选不再复核 | 已修复 |
| FREE-36-N13 | 低 | `scripts/main_v2.py:3450–3465`。 | `chain_retest` 批次由并行改为串行，单 relay 多批次耗时成倍增加（FREE-4-05 修复的性能回归） | 已修复 |
| FREE-36-N14 | 低 | `scripts/main_v2.py:2821–2833`。 | `check_udp_dns` ATYP=3 域名用 `socket.gethostbyname` 解析，无超时且仅 IPv4 | 已修复 |
| FREE-36-N15 | 低 | `scripts/main_v2.py:4875`、`4996`。 | `probe_residential_ai_unlock` 与 `probe_nodes_ippure` 共用 `print_once("probe_no_port")`，AI 无端口日志被抑制 | 已修复 |
| FREE-36-N16 | 低 | `scripts/main_v2.py:4163`（`r["exit_ip"]`）、`4229–4236`（`r["latency_ms"]`、`r["speed_bps"]`、`r["mitm_risk"]`、`r["is_stalled"]`）。 | `classify_and_export` 对分片结果字段直接下标访问，缺字段的损坏分片项中断整轮分类 | 已修复 |
| FREE-37-N01 | 低 | `scripts/main_v2.py:7263-7278`；同类：`run_stage_prepare` L6970–6972、`run_stage_probe` L7177–7178 | `run_stage_merge` 的 `setup_environment()` 仍在 `try` 之外，setup 失败时不写 `last_run_status.json` | 已修复 |
| FREE-37-N02 | 低 | `scripts/main_v2.py:6641-6647`、`6790-6793` | `main()` 覆盖 `_main_impl` 写入的 `aborted_verify_failed` 状态并清零计数 | 已修复 |
| FREE-37-N03 | 低 | `scripts/main_v2.py:5252-5257`（by-country）、`5265-5272`（residential-by-country）、`5280-5285`（airport-by-country）、`6435-6464`（门禁） | `export_all` 对仅含 openvpn/不可转换节点的国家桶写出空 TXT，触发 `verify_output_artifacts` 门禁失败 | 已修复 |
| FREE-37-N04 | 低 | `scripts/main_v2.py:5252-5257`、`5265-5272`、`5280-5285`；上游 `classify_and_export` L4230 附近、`_probe_via_socks` L2930 附近（范围外） | `export_all` 直接用未校验的 `country` 作为文件名，存在路径穿越/异常文件名风险 | 已修复 |
| FREE-37-N05 | 低 | `scripts/main_v2.py:6178-6207` | `cred_fingerprint` 仍漏 `plugin`/`plugin_opts`，不同 Shadowsocks 插件变体被误判重复 | 已修复 |
| FREE-37-N06 | 低 | `scripts/main_v2.py:5963`、`6077` | `update_readme` 硬编码 Concord 版本徽章与分片数，与 `CONCORD_VERSION`/`DEFAULT_SHARD_COUNT` 脱节 | 已修复 |
| FREE-37-N07 | 低 | `scripts/main_v2.py:7529-7535` | `run_stage_merge` 报告写入失败时状态写 `failed` 但进程正常退出，workflow 仍会提交产物 | 已修复 |
| FREE-37-N08 | 低 | `scripts/main_v2.py:6924-6930`、`6937-6959` | `_write_json_gz` / `_write_run_status_file` 失败时临时文件残留 | 已修复 |
| FREE-37-N09 | 低 | `scripts/main_v2.py:5145-5158` | `_swap_directory` 在两次 rename 之间崩溃会丢失旧目录 | 已修复 |
| FREE-37-N10 | 低 | `scripts/main_v2.py:6410-6418` | `verify_output_artifacts` 对 `residential.txt`/`airport.txt` 两者都不存在时静默跳过 | 已修复 |
| FREE-38-N01 | 中 | `airport/subscribe/collect.py:55-56`、`:112-119`、`:604-611`；`airport/subscribe/crawl/helpers.py:294-410`、`:425-472` | `_keep_subscription` 把 `(False, False)` 一律保留，流量/时长不达标但未过期的订阅不再被过滤（昨天 FREE-27-N02 修复引入的回归） | 已修复 |
| FREE-38-N02 | 中 | `airport/subscribe/collect.py:296`、`:42-53`；`airport/subscribe/crawl/helpers.py:675-677`；`airport/subscribe/airport.py:793`、`:948-1058`；`airport/subscribe/subco | 带端口或 IPv6 的机场域名在 `decode` 中必然失败：`naming_task` 生成的 artifact 含 `:`/`[]`，被 `subconverter.generate_conf` 路径校验拒绝 | 已修复 |
| FREE-38-N03 | 中 | `airport/subscribe/discovery.py:672-702`（重点 `:686`、`:690`）、`:281-291`；`airport/subscribe/airport.py:752-775`；`airport/subscribe/utils.py:139-168`、`:187-275`；`ai | 发现/直发/订阅解析路径缺少解压与响应体上限：`_fetch_path` 无上限读取与解压，`probe_direct_sub_url` 2MB 压缩体无上限解压，`_fetch_text` 15MB 上限不限制解压后大小 | 已修复 |
| FREE-38-N04 | 中 | `airport/subscribe/discovery.py:281-291`；`airport/subscribe/collect.py:533-540`；`airport/subscribe/merge_shards.py:415-433` | `probe_direct_sub_url` 在解压失败时直接返回 True，任意 200 + `Content-Encoding: gzip` 的坏响应都能通过直发订阅校验并进入 `subscribes-extra.txt` / `valid-domains.txt` | 已修复 |
| FREE-38-N05 | 中 | `airport/subscribe/airport.py:504-535`、`:554-560` | `_plan_fetch_ok` 把 `{"data": []}` 当作“确认无免费套餐”，仍可能误写 14 天 `no_free_plan` 冷却（FREE-27-N01 残留） | 已修复 |
| FREE-38-N06 | 低 | `airport/subscribe/airport.py:313-315` | `get_register_require` 用 `!= 0` 判断布尔字段，面板返回字符串 `"0"` 时被误判为需要验证/邀请码/验证码 | 已修复 |
| FREE-38-N07 | 低 | `airport/subscribe/airport.py:648`；`airport/subscribe/discovery.py:770-776` | 邮箱白名单 `gmail.com` 匹配未处理前导点/大小写，`allow_gmail_alias` 对 `.gmail.com` 或 `Gmail.com` 仍判为不可用 | 已修复 |
| FREE-38-N08 | 低 | `airport/subscribe/airport.py:396-435`、`:480-490`；调用方 `:665-682`、`:720-750` | `register` 在面板仅返回 `token`（无 Set-Cookie、无 `auth_data`）时返回 `("", "")`，调用方按失败处理，已创建账号/订阅被丢弃 | 已修复 |
| FREE-38-N09 | 低 | `airport/subscribe/mailtm.py:71-95` | `monitor_account` 首次两次 `get_messages` 都失败时以空基线进入轮询，恢复后把旧邮件当新验证码邮件返回（FREE-27-N05 残留） | 已修复 |
| FREE-38-N10 | 低 | `airport/subscribe/airport.py:1046-1060`；`airport/subscribe/collect.py:390-392`、`:551-552`、`:658`；`airport/subscribe/subconverter.py:55-146`；`airport/subscribe/ | `AirPort.decode` 只追加 `generate.ini` 从不清理，并发/多次调用下 section 累积；collect 的 cleanup 只删 `config.yaml` | 已修复 |
| FREE-38-N11 | 低 | `airport/subscribe/airport.py:700-705` | `get_subscribe` 临时邮箱分支在首个邮箱 `sen_email_verify` 失败时直接 `return "", ""`，不再尝试其余候选邮箱 | 已修复 |
| FREE-38-N12 | 低 | `airport/subscribe/mailtm.py:512-530`、`:457-497` | `MailTM.get_account` 未校验 `_make_account_request` 返回类型为 dict，JSON 列表响应会抛 TypeError | 已修复 |
| FREE-38-N13 | 低 | `airport/subscribe/discovery.py:331-349` | `follow_redirect` 对 SSRF/不安全 URL 也重试 3 次并 sleep 1–3 秒，且不关闭响应 | 已修复 |
| FREE-38-N14 | 低 | `airport/subscribe/discovery.py:498-515`；`airport/subscribe/collect.py:800-806` | `TelegramSource._page_urls` 在默认 `--pages sys.maxsize` 时按消息 ID 步进 20 生成全部页面，本地/非 workflow 调用可能发起数千次请求 | 已修复 |
| FREE-38-N15 | 低 | `airport/subscribe/collect.py:403-404`、`:425-427`、`:441-500` | `collect.py` `--skip` 模式未检查 `nodes` 为空；`except TypeError` 回退会吞掉 `generate_config` 内部 TypeError | 已修复 |
| FREE-39-N01 | 高 | `airport/subscribe/pool_helpers.py:22-28`（`_decompress_gzip`）、`31-35`（`_decompress_deflate`）、`38-49`（`_decompress_brotli`）、`52-71`（`decode_response`）；调用点 `airpo | pool_helpers.decode_response 解压无输出上限，2MB gzip 炸弹可膨胀至约 2GB 导致 OOM | 已修复 |
| FREE-39-N02 | 中 | `airport/subscribe/pool_helpers.py:58-70`、`airport/subscribe/merge_shards.py:258-262`。 | 误标 Content-Encoding 的订阅被判 decode_error 永久剪除（FREE-7-14 修复回归） | 已修复 |
| FREE-39-N03 | 中 | `airport/subscribe/workflow.py:168-200`（`find_existing`、`_merge_task`、`exists`）、`airport/subscribe/pipeline.py:107-153`（`assign_sites` 重复处理）。 | workflow.find_existing / pipeline.assign_sites 同 domain/index 去重时静默丢弃 uris/proxies 节点 | 已修复 |
| FREE-39-N04 | 中 | `airport/subscribe/merge_shards.py:158-191`（`_check_subscription_nodes`，L160-161 提前返回）、`airport/subscribe/pool_helpers.py:86-105`（`is_subscription_body` L91）。 | Clash YAML 订阅仅检查前 2000 字符含 "proxies:"，空 proxies/仅公告节点被判健康 | 已修复 |
| FREE-39-N05 | 低 | `airport/subscribe/pool_helpers.py:112-131`（L124-125）。 | pool_helpers._parse_domain 对 www.com/www.info 等剥离 www. 后得到裸 TLD | 已修复 |
| FREE-39-N06 | 低 | `airport/subscribe/workflow.py:142-154`（L146 `names = filenames or list(DEFAULT_CLEANUP_FILES)`）。 | workflow.cleanup 传入空列表时改为清理默认文件（默认值语义变化） | 已修复 |
| FREE-39-N07 | 低 | `airport/subscribe/merge_shards.py:296-301`（L299）。 | merge_shards --transient-max-fails 默认值在模块加载时 int(env)，空/非数字环境变量导致启动崩溃 | 已修复 |
| FREE-39-N08 | 低 | `airport/subscribe/merge_shards.py:407-408`。 | merge_shards 在 --skip-health-check 且无订阅时清空 transient-failures.json | 已修复 |
| FREE-39-N09 | 低 | `airport/subscribe/merge_shards.py:106-116`（L111-116）。 | merge_shards 分片目录存在但缺少部分文件时不记 missing/corrupt | 已修复 |
| FREE-39-N10 | 低 | `airport/subscribe/renewal.py:107-112`，使用点 `291`（payment）、`449`（close_ticket）、`541`（submit_ticket）。 | renewal._truthy_flag 拒绝字符串 "1"/"true"，payment/close_ticket/submit_ticket 可能误判失败 | 已修复 |
| FREE-39-N11 | 低 | `airport/subscribe/subconverter.py:22-33`、`airport/subscribe/pipeline.py:286-297`。 | subconverter._is_safe_relative_path 未拒绝 NUL/控制字符，convert_proxies 遇 NUL 路径抛未捕获 ValueError | 已修复 |
| FREE-39-N12 | 低 | `airport/subscribe/workflow.py:119-136`（L128-134）、`airport/subscribe/pipeline.py:202-207`（skip 分支已剥离 `_source_sub`，非 skip 路径未剥离）、`airport/subscribe/clash.py:58- | workflow.liveness_fillter 未剥离 _source_sub，check_alive_proxies 返回节点可能携带来源订阅 URL | 已修复 |
| FREE-39-N13 | 低 | `airport/subscribe/clash.py:42-82`（L65 `target = os.path.join(path, filename)`）。 | clash.generate_config 未校验 filename，可写出 workspace 之外 | 已修复 |
| FREE-39-N14 | 低 | `airport/subscribe/renewal.py:837-948`（L842-843）。 | renewal.add_traffic_flow 对非 base64 邮箱/密码直接失败并打印 traceback | 已修复 |
| FREE-39-N15 | 低 | `airport/subscribe/workflow.py:210-262`（L241-243 `if isinstance(sub, list): items.append(site); continue`）。 | workflow.merge_config 对多订阅列表站点仍跳过去重（FREE-7-35 残留） | 已修复 |
| FREE-39-N16 | 低 | `airport/subscribe/merge_shards.py:281-283`。 | merge_shards.check_sub_health 将未预期异常判为永久 check_error | 已修复 |
| FREE-40-N01 | 中 | `airport/subscribe/utils.py:139-167`（`_decompress_http_content`）、`187-274`（`http_get`，核心 222-243） | `http_get` 的 `max_size` 不限制解压后体积（FREE-8-01 修复引入的 gzip 炸弹回归） | 已修复 |
| FREE-40-N02 | 中 | `outbound/hysteria.py:25-41,55-71`（protocol/obfs）；`outbound/mieru.py:24-44`（transport/multiplexing/handshake-mode）；`outbound/snell.py:15-59`（obfs-opts.mode）；`ou | 验证器用 `wrap()` 去空白校验但未写回，带空白枚举/网络字段通过校验后被 mihomo 拒绝或误判为 tcp | 已修复 |
| FREE-40-N03 | 中 | `outbound/hysteria.py:21-48` | Hysteria v1 未校验必填 `up`/`down` 与 `hop-interval`，且 `auth` base64 凭据被误拒 | 已修复 |
| FREE-40-N04 | 中 | `outbound/mieru.py:24-44`（核心 35-41） | Mieru 缺省 `transport` 未写回，mihomo 要求显式 TCP/UDP | 已修复 |
| FREE-40-N05 | 中 | `outbound/vpn.py:37-71`（WireGuardVerifier）、`120-147`（MasqueVerifier） | WireGuard/Masque 未校验必填 `ip`/`ipv6` 与密钥格式，mihomo ParseProxy 直接报错 | 已修复 |
| FREE-40-N06 | 中 | `outbound/trojan.py:31-35` | Trojan `ss-opts` 只校验 dict，不校验 enabled/password/method | 已修复 |
| FREE-40-N07 | 中 | `outbound/snell.py:15-59` | Snell `obfs-opts` 只校验 mode 枚举，不校验 shadow-tls/restls/jls 必填字段与 v6 mode；非 mihomo 允许 mihomo 专属模式 | 已修复 |
| FREE-40-N08 | 中 | `outbound/common.py:90-103`（`check_ports`）、`128-153`（`_normalize_port`/`check_optional_port`）；`outbound/mieru.py:24-27` | 空白 `port: ""` 在可选端口/端口跳跃场景通过校验并原样输出，mihomo 解析 int 失败 | 已修复 |
| FREE-40-N09 | 低 | `outbound/common.py:343-361` | `verify_hop_interval` 接受 mihomo 无法解析的数值形式，且拒绝 mihomo 接受的空串 | 已修复 |
| FREE-40-N10 | 低 | `outbound/common.py:306-320` | `verify_traffic` 拒绝数值 0，且对 hysteria v1 接受 "0" | 已修复 |
| FREE-40-N11 | 低 | `airport/subscribe/utils.py:598-643`（核心 602-604） | `mask` 对非 URL/无 scheme 字符串原样返回，日志脱敏可泄露 token | 已修复 |
| FREE-40-N12 | 低 | `airport/subscribe/utils.py:571-596`（核心 582-586） | `hide` 仍保留长度 ≤3 的路径段（FREE-29-N02 部分修复残留） | 已修复 |
| FREE-40-N13 | 低 | `airport/subscribe/utils.py:540-562` | `load_dotenv` 未捕获非 UTF-8 文件的 UnicodeDecodeError | 已修复 |
| FREE-40-N14 | 低 | `airport/subscribe/utils.py:139-167` | `_decompress_http_content` 缺 brotli 时返回原始压缩字节，解码为乱码；异常静默返回原始数据 | 已修复 |
| FREE-40-N15 | 低 | `outbound/common.py:155-176`（核心 173-174） | `alpn` 仅校验 list 类型，不校验元素为字符串 | 已修复 |
| FREE-40-N16 | 低 | `outbound/transport.py:150-169` | `verify_ws_opts` 不校验 `v2ray-http-upgrade` 等字段类型 | 已修复 |
| FREE-40-N17 | 低 | `outbound/tls.py:69-101`；`outbound/anytls.py:14-24` | `verify_optional_str_dict` 不 trim 必填字符串值，且不校验额外字段类型 | 已修复 |
| FREE-40-N18 | 低 | `outbound/common.py:332-341` | `verify_bbr_profile` 用 wrap 校验但不写回，带空白值通过并保留 | 已修复 |
| FREE-40-N19 | 低 | `outbound/common.py:105-126` | `parse_port_ranges` 不限制段数（mihomo 上限 28）且不接受 `*`/空段 | 已修复 |
| FREE-40-N20 | 低 | `airport/subscribe/utils.py:51-62,187-200` | `_SafeRedirectHandler` 未传递 `allow_local_controller` | 已修复 |
| FREE-41-N01 | 中 | `airport/subscribe/crawl/helpers.py:639-660`（base64 解码与 decoded 判定）、`:636`（协议正则）、`:369-375`（`check_status` 回退到 `check_protocol`）。 | `_looks_like_subscription` 收紧 base64 判定后误杀 BOM、`https://`、`ssh://` 与 JSON 数组订阅 | 已修复 |
| FREE-41-N02 | 中 | `airport/subscribe/crawl/helpers.py:318`（`utils.is_suspicious_url(url)`）、`:36-54`（`_REJECT_CONTENT_TYPE_PREFIXES` 含 `application/gzip`、`application/x-gzip`）、`:3 | `.gz` 订阅 URL 仍被 `is_suspicious_url` 判可疑，`application/gzip` 仍被 `_should_reject_response` 拒绝 | 已修复 |
| FREE-41-N03 | 中 | `airport/subscribe/crawl/helpers.py:425-470`（`is_expired`）、`:294-412`（`check_status`）；跨文件 `airport/subscribe/collect.py:55-56`（`_keep_subscription`）、`:115-119`、 | `is_expired`/`check_status` 与 `collect.py:_keep_subscription` 组合导致流量/时长不达标订阅被保留 | 已修复 |
| FREE-41-N04 | 中 | `scripts/main_v2.py:668-670`（范围外，属 FREE-3/4/5）；调用点 `:698`（`_response_body_text`）、`:2004`（`http_get` `max_bytes`）；测试 `scripts/test_parsers.py:2274-2276`。 | `_is_collector_state_url` 仅路径子串匹配，任意域名可冒充 collector-state 获得 256 MiB 上限 | 已修复 |
| FREE-41-N05 | 中 | `scripts/main_v2.py:673-706`（范围外，属 FREE-3/4/5）；测试 `scripts/test_parsers.py:2277-2289`。 | `_response_body_text` 对 `.gz` URL 的明文回退失效，`_gunzip_limited` 对非 gzip 数据返回空字节 | 已修复 |
| FREE-41-N06 | 低 | `scripts/vpngate_source.py:172-176`（`_to_int`）、`:228-232`（`_safe_int`）、`:272-276`（`update_vpngate_state` 内局部 `_safe_int`）。 | `vpngate_source` 数值兜底未捕获 `OverflowError`，`Infinity`/`1e309` 可击穿 `_safe_int`/`_to_int` | 已修复 |
| FREE-41-N07 | 低 | `airport/subscribe/config/models.py:254-255`（`RenewConfig.accounts`）、`:677-678`（`TelegramConfig.channels`）、`:711-712`（`TwitterConfig.users`）、`:810-811`（`GroupCo | 配置显式 `null` 处理不一致：`CrawlConfig` 已修，其余 7 处仍抛 ParseError | 已修复 |
| FREE-41-N08 | 低 | `airport/subscribe/config/models.py:90-92`（`TaskParams.parse`）、`:103-122`（`TaskParams.merge`）。 | `TaskParams.parse` 对 `include`/`exclude`/`push_to` 的 `null` 生成 `""`/`[]`，`merge` 时覆盖上层配置 | 已修复 |
| FREE-41-N09 | 低 | `airport/subscribe/config/models.py:476-479`（`PageJob.parse`）、`:498-500`（`expand_urls` 分页检查）、`:501-502`（非分页列表）。 | `PageJob` 页数上限 off-by-one，且非分页 `url` 列表无上限 | 已修复 |
| FREE-41-N10 | 低 | `airport/subscribe/crawl/helpers.py:376-394`。 | `check_status` 捕获 `HTTPError` 后读取 body 但未关闭 `e` | 已修复 |
| FREE-41-N11 | 低 | `airport/subscribe/crawl/helpers.py:543-561`。 | `_read_subscription_body` gzip 边界：首块 1 字节 magic 探测失败、多 member 只解第一段、gzip 头+明文直接判过期 | 已修复 |
| FREE-41-N12 | 低 | `scripts/vpngate_source.py:301-304`。 | `vpngate://` URI 对 IPv6 `server` 未加方括号 | 已修复 |
| FREE-41-N13 | 低 | `scripts/main_v2.py:984-999`（范围外，属 FREE-3/4/5）；测试 `scripts/test_parsers.py:2254-2263`。 | Concord 版本校验：预发布 `0.1.1-rc1` 被当作 `0.1.1` 接受；stdout 仅空白、stderr 有版本时误判 | 已修复 |
| FREE-41-N14 | 低 | `scripts/test_parsers.py:1401-1406`、`:2254-2263`、`:2274-2289`。 | `test_parsers.py` 回归覆盖缺口：Phase 17 未测伪造 collector-state 路径与 `.gz` 明文回退，Phase 16 未测 stderr/预发布，Phase 14 状态键与测试数据不匹配 | 已修复 |
| FREE-41-N15 | 低 | `airport/subscribe/crawl/extract.py:75`、`:110-111`。 | `extract_subscribes` 的 `include` 语义从“额外提取正则”改为“过滤正则” | 已修复 |
| FREE-41-N16 | 低 | `scripts/vpngate_source.py:66-74`。 | `vpngate_source.parse_ovpn_safe` 接受私有/回环 `remote` 地址 | 已修复 |
| FREE-41-N17 | 低 | `airport/subscribe/config/models.py:679-683`（Telegram channels）、`:713-717`（Twitter users）、`:892-896`（Storage items）、`:1054-1058`（ProcessConfig groups）、`:745-749 | 配置映射键 trim 后重复静默覆盖 | 已修复 |
| FREE-41-N18 | 低 | `scripts/vpngate_source.py:112-119`、`:156-166`。 | `vpngate_source._pick` 首个键为非空非字符串时遮蔽后续有效键 | 已修复 |
| FREE-42-N01 | 中 | `collector/Discover/TelegramCollector.cs:471-525`（关键判定 L512） | `AddCodeBlockUris` 续行拼接把任意无空白非 URI 行拼进上一条 URI（FREE-31-N01 修复残留/回归） | 已修复 |
| FREE-42-N02 | 中 | `collector/core/SubscriptionFinder.cs:105-166`（关键 L116-118、L160-165） | `SubscriptionFinder` L3 判为 `NotNodeRepo` 时丢弃 L1 已命中的有效链接并永久拉黑仓库 | 已修复 |
| FREE-42-N03 | 中 | `collector/Discover/Program.cs:355-375`（关键 L367-368） | `LoadRegistry` 重建 `OrdinalIgnoreCase` 字典遇到大小写变体重复键会抛异常，整份 registry 回退 legacy `sub_health.json` | 已修复 |
| FREE-42-N04 | 低 | `collector/core/NodeParser.cs:766-778`（关键 L768） | `GetDedupKey` 对 query 含裸 `@` 的 vless/trojan/hy2/hysteria/tuic/anytls 返回 `null` 或错误主机键 | 已修复 |
| FREE-42-N05 | 低 | `collector/core/NodeParser.cs:45-47, 94-109`（关键 L100）；`collector/Discover/TelegramCollector.cs:482, 503, 521, 540` | `SplitNodeLines`/`InlineUriRegex` 与 Telegram `TrimEnd` 未裁剪 `]`、`}`/Markdown 链接后缀 | 已修复 |
| FREE-42-N06 | 低 | `collector/Discover/TelegramCollector.cs:298-306`（关键 L300） | `SyncSeeds` 对 `tg_seeds.json` 中 `null` 元素未判空，NRE 被 catch 吞掉并中止后续种子加载 | 已修复 |
| FREE-42-N07 | 低 | `collector/Discover/TelegramCollector.cs:696-735` | `IsPublicIpAddress` 仍漏掉若干 IANA 特殊用途 IPv4/IPv6 段（FREE-31-N05 残留） | 已修复 |
| FREE-42-N08 | 低 | `collector/Discover/CollectorState.cs:67-95`（关键 L71） | `CollectorStateStore` 在 `Settings` 为 `null`（或根为 `null`）时静默重置且不备份损坏文件（FREE-31-N09/FREE-10-27 残留） | 已修复 |
| FREE-42-N09 | 低 | `collector/Discover/Program.cs:660-680`（`AddLines`）、`1022-1031`（`hotList`）；`.github/workflows/update.yml:152` | `hot.txt.gz` 的 `SeenCount` 被同源重复行与 TG 滚动缓存重复累加，与“≥ 2 来源”口径不符 | 已修复 |
| FREE-42-N10 | 低 | `collector/core/GitHubService.cs:355, 376`；`collector/Discover/Program.cs:272, 813` | 网络异常过滤遗漏 `IOException`/`HttpIOException`，单源传输异常可能中止整轮搜索或导出 | 已修复 |
| FREE-42-N11 | 低 | `collector/Discover/Program.cs:1026-1045`；`scripts/main_v2.py:662-670, 1908-1917` | collector 侧 `clean-high-signal`/`all-nodes`/`delta-added` 无体积上限或体积日志，256 MiB 放宽仍可能被再次击穿 | 已修复 |
| FREE-42-N12 | 低 | `collector/core/NodeParser.cs:713-715` | `IsCleanNodeUri` 对 `security=reality` 仅检查 `pbk=` 子串，空 `pbk` 仍判为 clean | 已修复 |
| FREE-43-N01 | 中 | `web/functions/_shared.js:246-263`（过滤在 248）；`web/functions/api/summary.js:69`；`web/vite.config.ts:117`；展示 `web/src/components/OverviewView.tsx:348`、`web/src/com | `computePnh` 只识别 `collector://`，遗漏 collector-state Release 的 https 源，主池失败被掩盖/修复后仍漏计 | 已修复 |
| FREE-43-N02 | 中 | `web/tests/web.test.mjs:77-84`（失败断言 81）、`:238-250`（失败断言 247）。 | 当前 main 的 web 测试有 2 条失败：测试硬编码断言实时 README 含 `OTHER`，但 README 已无 `OTHER` 行 | 已修复 |
| FREE-43-N03 | 低 | `web/functions/sub/[[path]].js:3-12`（OPTIONS 返回 ACAO ``）、`:25`、`:42-47`（GET 响应只有 Content-Type/Cache-Control）；`web/functions/_shared.js:327-335`（`jsonResponse` 仅 | `/sub/*` GET 响应缺少 `Access-Control-Allow-Origin`，与 OPTIONS 预检声明的 CORS 不一致 | 已修复 |
| FREE-43-N04 | 低 | `web/functions/_shared.js:302`；`web/functions/sub/[[path]].js:37-41`；`web/vite.config.ts:239-241`。 | `STATIC_SUB_MAP` 仍保留 `raw/pnh -> ProxyNodeHub`，与 FREE-32-N02 清理不一致，且 dev 返回 404、生产尝试上游拉取 | 已修复 |
| FREE-43-N05 | 低 | `web/functions/api/pool.js:15-16,31-33`；`web/vite.config.ts:155-156,174`；`web/src/types.ts:66`；`web/src/components/SourcesView.tsx:57-60,229-240`（未消费 `truncated | 机场池 API 截断 650 条但前端不展示 `truncated/total/shown`，超出部分静默隐藏且无法搜索 | 已修复 |
| FREE-43-N06 | 低 | `web/functions/api/pool.js:13,28-40`；`web/functions/_shared.js:327-335`；`web/src/lib/api.ts:11-17`；`web/README.md:19`。 | `/api/pool?tab=subscribes` 锁定响应可公开缓存且无 `Vary: X-Sub-Key`，按请求头解锁可能拿到脱敏缓存 | 已修复 |
| FREE-43-N07 | 低 | `web/functions/api/summary.js:30`（degraded 只看 fetch rejected/readmeOk/healthOk）；`web/src/components/PipelineBanner.tsx:48`；`web/src/App.tsx:268-277`。 | `degraded` 不反映 `health.failed_sources`，主池失败时顶部仍显示“全链路在线” | 已修复 |
| FREE-44-N01 | 中 | `.github/workflows/airport.yml:51-82`（discover）、`:139-170`（collect-shard）；对照 `:250-281`（merge，写侧）与 `.github/workflows/update.yml:200-256,370-426`（读侧重试+回退） | airport.yml 只读 job（discover / collect-shard）Release 回读仍 fail-fast，瞬时 GitHub API 错误会中止海选与分片 | 已修复 |
| FREE-44-N02 | 中 | `config/myclash/concordConfigLite.yaml:483-485`、`config/myclash/mihomoConfigLite.yaml:510-512`；`scripts/main_v2.py:5503`（生成配置直接使用模板 rules）、`:5573`（漏网之鱼组含默认代理/直连 | config/myclash 将 NETWORK,UDP,REJECT 移到 MATCH 之前，所有未匹配 UDP（含原本走漏网之鱼直连/代理的 UDP）被拒绝 | 已修复 |
| FREE-44-N03 | 低 | `.github/workflows/airport.yml:105-114`（上传 `if: always()`）、`:172-178`（collect-shard 下载 `if: needs.discover.result == 'success'`）、`:225-231`（merge 下载同条件） | airport.yml discovered artifact 上传用 if: always()，但 collect-shard/merge 下载条件只允许 discover success，失败时产出的部分 domains.txt 被丢弃 | 已修复 |
| FREE-44-N04 | 低 | `.github/workflows/sync-myclash.yml:95-115`（`normalize_udp_reject`）、`:127-130`（归一化后写文件） | sync-myclash.yml normalize_udp_reject 仅精确匹配两行字符串，上游格式变化会静默跳过归一化并覆盖本地修复 | 已修复 |
| FREE-44-N05 | 低 | `.gitignore:1-27`；`.github/workflows/airport.yml:231-247`（`shards/discovered`、`shards/shard-`） | .gitignore 缺少 shards/，airport merge 本地复现会留下未跟踪目录 | 已修复 |
| FREE-44-N06 | 低 | `.github/workflows/update.yml:110-114` | update.yml collector 回退下载用 2>/dev/null // true 静默吞掉非 404 错误 | 已修复 |
| FREE-44-N07 | 低 | `.github/workflows/update.yml:95,105-109` | update.yml collector 成功分支 cp -f 失败被忽略，fresh=true 仍写入 | 已修复 |
| FREE-44-N08 | 低 | `.github/workflows/sync-myclash.yml:22-23`（checkout 未指定 ref）、`:154-183`（commit 后 `git push origin main`） | sync-myclash.yml workflow_dispatch 从非 main 分支触发时，提交后 git push origin main 必失败 | 已修复 |
| FREE-44-N09 | 低 | `config/myclash/concordConfigLite.yaml:451,477`；`config/myclash/mihomoConfigLite.yaml:478,504` | config/myclash 两份模板存在重复且不可达的 RULE-SET,private_ip,DIRECT（无 no-resolve） | 已修复 |

| FREE-45-N01 | 中 | `scripts/main_v2.py:722`（`tail = d.flush(max_bytes - len(out) + 1)`），调用方 `_response_body_text` L734–737（普通源 `MAX_DECOMPRESSED_BYTES=64 MiB`，collector-state `... | `_gunzip_limited` 的 `d.flush(max_bytes - len(out) + 1)` 按上限分配输出缓冲区，每次 gzip 解压瞬时占用 64 MiB / 256 MiB | 已修复 |
| FREE-45-N02 | 低 | `scripts/main_v2.py:711-729`（`while data and data[:2] == b"\x1f\x8b":` 与 `data = d.unused_data`）。 | `_gunzip_limited` 对“有效 gzip member + 尾部非 gzip 垃圾”静默返回部分内容 | 已修复 |
| FREE-45-N03 | 低 | `scripts/main_v2.py:596`（`infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)`），调用方 `http_get` L749（每次请求与每次重定向）、`download_file` L887（每次跳转）。 | `_is_safe_public_url` 的 `socket.getaddrinfo` 无超时，慢 DNS 可阻塞抓取 worker 越过 deadline | 已修复 |
| FREE-45-N04 | 低 | `scripts/main_v2.py:1029-1033`（`for ln in lines: core = _concord_version_core(ln); if core: actual_line, actual_core = ln, core; break`）。 | `_verify_concord_exe` 取首个含任意版本号的行，警告/工具链版本行会误判合法内核 | 已修复 |
| FREE-45-N05 | 低 | `scripts/main_v2.py:472-490`（`b64_decode` 仅 `data.strip()`）、`scripts/main_v2.py:1813-1822`（`probe = text.strip()` 后 `b64_decode(probe)`）。 | `extract_nodes_from_text`/`b64_decode` 不剥离 UTF-8 BOM，BOM 开头的 base64 订阅解析为 0 节点 | 已修复 |
| FREE-46-N01 | 低 | `scripts/main_v2.py:4437–4438`；对照第一个循环 `4311–4312`。 | [置信度: 高] `classify_and_export` 的 `chain_failed` 循环未跳过非 dict 项，N16 容错不一致 | 已修复 |
| FREE-46-N02 | 低 | `scripts/main_v2.py:4957`。 | [置信度: 高] `apply_ippure_info` 对超大整数 `fraudScore` 触发 `math.isfinite` OverflowError（N05 修复引入的新回归） | 已修复 |
| FREE-46-N03 | 低 | `scripts/main_v2.py:3562–3569`（`try: batch_res = fut.result() or [] except Exception: batch_res = []` 后无条件 `tested_keys.add(k)`）。 | [置信度: 高] `chain_retest` 批次异常被吞后仍把整批候选记入 `tested_keys`，未测候选被误降级 | 已修复 |
| FREE-46-N04 | 低 | `scripts/main_v2.py:4710`（`kind = (outbound.get("type") or proto or "").lower()`）、`4719`（`int(outbound.get("alter_id") or 0)`）；调用点 `4509`（`classify_and_expor... | [置信度: 高] `assess_node_security` 对畸形 outbound 仍抛异常，N04 畸形出站隔离不完整 | 已修复 |
| FREE-46-N05 | 低 | `scripts/main_v2.py:5119–5123`（每次 `info` 返回都自增）、`5169–5197`（重试循环）、`5200`（打印 `命中 {checked_ok}/{len(representatives)}`）。 | [置信度: 高] `probe_nodes_ippure` 复核重试重复计数 `checked_ok` / `native_cnt` / `broadcast_cnt` | 已修复 |
| FREE-46-N06 | 低 | `scripts/main_v2.py:3274`（`test_batch_nodes`）、`4793`（`probe_top_nodes_speed._run_speed_batch`）、`5043`（`probe_nodes_ippure._run_ippure_batch`）、`5216`（`probe_r... | [置信度: 高] 端口分配中途失败时已分配端口未释放（N01 残留） | 已修复 |
| FREE-46-N07 | 低 | `scripts/main_v2.py:4546`（`float(n.get("speed_bps") or 0.0)`）、`4561`（`_pass_speed` 的 `float(node.get("speed_mbps") or 0.0)`）、`4349`（`int(r.get("confidence") ... | [置信度: 高] `classify_and_export` 对字段类型损坏的分片项仍抛异常（N16 残留） | 已修复 |
| FREE-46-N08 | 低 | `scripts/main_v2.py:3278–3285`。 | [置信度: 高] `test_batch_nodes` 配置构建异常直接返回 `[]`，整批静默丢失且不二分回退 | 已修复 |
| FREE-47-N01 | 低 | `scripts/main_v2.py:5429-5433`（`build_group`）、`scripts/main_v2.py:5477`（openvpn 导出循环） | `export_all` 的 `build_group` 与 openvpn 导出循环仍假设 `outbound` 为 dict，非 dict 会直接崩溃 | 已修复 |
| FREE-47-N02 | 低 | `scripts/main_v2.py:7127-7133` | `_main_impl` 报告写入失败仍正常返回（退出码 0），与 `run_stage_merge` 的 N07 修复不一致 | 已修复 |
| FREE-47-N03 | 低 | `scripts/main_v2.py:6927-6934`、`scripts/main_v2.py:6943`、`scripts/main_v2.py:7258-7259` | `main()` 的状态守卫在初始 `running` 写入失败时会保留上一轮终态，不再写 `failed` | 已修复 |
| FREE-47-N04 | 低 | `scripts/main_v2.py:7313-7339` | `run_stage_prepare` 不清理 `shard_dir` 中旧的 `shard-*.json.gz`，本地重跑分片数减少时会残留旧分片 | 已修复 |
| FREE-47-N05 | 低 | `scripts/main_v2.py:7428-7430`（对比 L7455） | `_enrich_shard_alive` 预过滤对所有节点使用 `RES_MAX_LATENCY_MS`，环境变量把家宽门槛调低于普通门槛时会提前丢弃普通节点 | 已修复 |
| FREE-47-N06 | 低 | `scripts/main_v2.py:7594-7606` | `run_stage_merge` 的 `_meta_int` 接受数字字符串与浮点并静默截断，损坏 meta 不会进入 `aborted_corrupt_meta` | 已修复 |
| FREE-48-N01 | 中 | `airport/subscribe/airport.py:773-823`（重点 `:795-805`、`:817-820`）；对照旧实现 `utils.http_get`（`utils.py:252-343`） | [置信度 高] `AirPort._fetch_text` 重写引入回归：读超时/连接错误不再重试，误标 gzip 的明文订阅被拒 | 已修复 |
| FREE-48-N02 | 低 | `airport/subscribe/discovery.py:768-794`；`airport/subscribe/airport.py:303-352`；`airport/subscribe/urlvalidator.py:93-113` | [置信度 高] `DomainValidator.validate` 接受私有/回环/不安全 URL，未做 SSRF 安全校验 | 已修复 |
| FREE-48-N03 | 中 | `airport/subscribe/discovery.py:680-714`（重点 `:708-710`）、`:668-678` | [置信度 高] `BackendResolver._fetch_path` 将瞬时 DNS/SSL/超时错误当作 `blocked=True`，`resolve` 直接丢弃域名 | 已修复 |
| FREE-48-N04 | 中 | `airport/subscribe/discovery.py:835-850`（重点 `:847-849`）；对照 `collect.py:202-213`（FREE-6-02 已修） | [置信度 高] `AirportCollector._discover` 后来源空字段覆盖前来源非空 `coupon`/`invite_code`/`api_prefix` | 已修复 |
| FREE-48-N05 | 低 | `airport/subscribe/airport.py:987-993`、`:1075-1081`；`airport/subscribe/crawl/helpers.py:499` | [置信度 高] `AirPort.check_protocol` 拒绝 IPv6 节点链接，`decode` 纯文本 IPv6 订阅不做 base64 预处理 | 已修复 |
| FREE-48-N06 | 低 | `airport/subscribe/airport.py:1095-1122`（重点 `:1096`、`:1114-1116`） | [置信度 高] `AirPort.decode` 在 `_SUBCONVERTER_LOCK` 内 `time.sleep(random.random())`，串行化所有解码转换 | 已修复 |
| FREE-48-N07 | 低 | `airport/subscribe/discovery.py:506-522`（重点 `:519-522`） | [置信度 高] `TelegramSource._page_urls` 在页数 clamp 前物化全部 `range`，超大 cursor 可致内存/CPU 放大 | 已修复 |
| FREE-48-N08 | 低 | `airport/subscribe/mailtm.py:71-98`；各提供商 `get_messages`：`:320-353`（SnapMail）、`:406-440`（LinShiEmail）、`:544-591`（MailTM）、`:683-705`（MOAKT）、`:806-836`（Emailnat... | [置信度 中] `mailtm` 的 `_last_fetch_ok` 在逐条解析/详情抓取前置 True，解析失败会被当作“成功空邮箱” | 已修复 |
| FREE-48-N09 | 低 | `airport/subscribe/airport.py:354-375`（重点 `:373`） | [置信度 高] `AirPort.sen_email_verify` 直接返回 `data` 原值，字符串 `"false"`/`"0"` 被当作发送成功 | 已修复 |
| FREE-48-N10 | 低 |  | [置信度 高] 多处 `safe_urlopen`/`opener.open` 响应未关闭，连接/句柄延迟释放 | 已修复 |
| FREE-48-N11 | 低 | `airport/subscribe/collect.py:91`（本地 `subscribes.txt`）、`:169`/`:172`（本地/仓库 `domains.txt`）、`:224`（`customize_link` 本地文件）、`:367`（`discover_only` 上传 `domains.tx... | [置信度 高] `collect.py` 读取本地/Release 状态文件未捕获 `UnicodeDecodeError`/`OSError`，损坏文件会中止整轮 | 已修复 |
| FREE-48-N12 | 低 | `airport/subscribe/mailtm.py:469-509`（重点 `:477-509`） | [置信度 高] `MailTM._make_account_request` 将 `json.loads` 放在重试 try 内，200 非 JSON 会重复创建账号 | 已修复 |
| FREE-49-N01 | 高 | `.github/workflows/ci.yml:25`；`scripts/test_parsers.py:2263-2280`；`scripts/main_v2.py:949-1000`。 | ci.yml 的 scripts-tests 在 ubuntu-latest 必然失败：阶段 15 用 Windows zip 夹具走 Linux tar.gz 解压路径 | 已修复 |
| FREE-49-N02 | 中 | `airport/subscribe/merge_shards.py:121-125`、`341-346`、`521-522`、`530-545`；生产方 `.github/workflows/airport.yml:240-251`、`362-365`；`airport/subscribe/collect.py... | merge_shards missing_files 把可选/未上传文件当缺失，partial_shards 每轮恒为 true 并写入虚假 Release 缺片告警 | 已修复 |
| FREE-49-N03 | 中 | `airport/subscribe/pool_helpers.py:139-157`（`clash_proxy_names`）、`160-164`（`_has_real_clash_proxy`）、`167-190`（`is_subscription_body`）；`airport/subscribe/merg... | FREE-39-N04 修复对完整 Clash YAML 做 yaml.safe_load，健康检查/探测对 2–4MB 订阅产生数秒至数十秒 CPU 开销 | 已修复 |
| FREE-49-N04 | 中 | `airport/subscribe/merge_shards.py:172-214`（L174 仅检查前 2000 字符、L187-196 base64 只识别 URI scheme、L202-203 无代理行直接返回 ok）；`airport/subscribe/pool_helpers.py:160-164`。 | _check_subscription_nodes 对纯文本公告订阅、base64 编码 Clash YAML 公告、2000 字符后才出现 proxies: 的公告、非法 YAML 公告均返回 (True, "ok") | 已修复 |
| FREE-49-N05 | 中 | `airport/subscribe/urlvalidator.py:12-97`（REGEX 主机名/TLD 部分）、`93-97`（`isurl`）；调用点 `check_url_safety`（L145）、`utils._validate_url_with_retry`、`push` 各构造器、`colle... | urlvalidator.isurl 正则在长主机名+非法尾字符上二次方回溯（ReDoS） | 已修复 |
| FREE-49-N06 | 中 | `.github/workflows/ci.yml:40`；`airport/subscribe/tests/test_review_fixes.py`（61 个 `@register` 函数 + 自定义 `main()`，无 `unittest.TestCase`）。 | ci.yml 的 airport-tests 只跑 unittest discover（62 条），未运行 test_review_fixes.py 的 61 条回归测试 | 已修复 |
| FREE-49-N07 | 低 | `airport/subscribe/pool_helpers.py:87-116`（`_looks_like_subscription_or_html` 只识别 Clash/URI/HTML）；`airport/subscribe/merge_shards.py:282-288`。 | decode_response_ex 对误标 gzip/deflate 的 base64 订阅仍判 decode_error（5 轮后剪除），FREE-39-N02 修复残留 | 已修复 |
| FREE-49-N08 | 低 | `airport/subscribe/renewal.py:839-850`。 | renewal._decode_account_field 用 validate=True 解码 base64，带空白/换行的 base64 账号回退为明文导致登录失败；明文恰为可打印 base64 时被误解码 | 已修复 |
| FREE-49-N09 | 低 | `airport/subscribe/workflow.py:221-243`（L243 `return all(sub in tsubs for sub in rsubs)`）。 | workflow.merge_config 对订阅列表子集/超集站点合并结果依赖顺序，单订阅在前时保留重复站点 | 已修复 |
| FREE-49-N10 | 低 | `airport/subscribe/pipeline.py:292`、`319-331`；`airport/subscribe/subconverter.py:150-175`；`airport/subscribe/utils.py:419-440`；对照 `airport/subscribe/airport.... | pipeline.convert_proxies 把 generate.ini 写到 workspace，而 subconverter 二进制位于 airport/subconverter 且 utils.cmd 不设 cwd，与 airport.py/collect.py 写法不一致（当前无调用方） | 已修复 |
| FREE-50-N01 | 中 | `airport/subscribe/utils.py:165-173`（`_looks_like_text`）、`198-227`（`_decompress_http_content`，gzip 202-207、deflate 208-216、br 217-227）。 | `_looks_like_text` 512 字节严格 UTF-8 解码使误标 gzip 的非 ASCII 明文回退返回空串（FREE-40-N14 修复回归） | 已修复 |
| FREE-50-N02 | 中 | `airport/subscribe/utils.py:280`（`length = None if max_size is None or max_size <= 0 else max_size`）、`288`（`decompress_limit`）、`297-310`（`raw = response.read... | `http_get` 默认 `max_size=None` 时 `response.read(None)` 无上限读取原始响应体（FREE-40-N01 修复残留） | 已修复 |
| FREE-50-N03 | 中 | `airport/subscribe/outbound/snell.py:22-107`（核心 24-53 版本与 v6 mode、55-107 obfs-opts；`auth_field` 110-111）。 | Snell v6/v4 校验缺口：v6 PSK 长度、低版本 `mode`/`userkey`、v6 obfs tls/http 未拦截，mihomo `ParseProxy` 报错导致整份配置加载失败（FREE-40-N07 残留） | 已修复 |
| FREE-50-N04 | 低 | `airport/subscribe/utils.py:152-163`（`_decompress_zlib_limited`）、`202-207`（gzip 分支）。 | `_decompress_zlib_limited` 只解压第一个 gzip member，多成员 gzip 响应被截断（FREE-40-N01 修复回归） | 已修复 |
| FREE-50-N05 | 低 | `airport/subscribe/outbound/common.py:187-193`（`check_common_optional`）、`airport/subscribe/outbound/tls.py:72-78`（`_verify_opt_extra_fields`）。 | `alpn: []` 被新校验拒绝（FREE-40-N15 修复过严） | 已修复 |
| FREE-50-N06 | 低 | `airport/subscribe/outbound/common.py:105-126`（`parse_port_ranges`）、`371-410`（`verify_hop_interval`）。 | `parse_port_ranges` / `verify_hop_interval` 与 mihomo `newIntRange(s)` 语义不一致（FREE-40-N09/N19 残留） | 已修复 |
| FREE-50-N07 | 低 | `airport/subscribe/outbound/snell.py:11,24-53`；`airport/subscribe/outbound/quic.py:51,76-86`。 | 过度严格拒绝 mihomo 合法值：Snell v6 `mode: ""`、Snell `version: 0`、Tuic `udp-relay-mode: ""`、ShadowQuic `quic-versions` 别名 | 已修复 |
| FREE-50-N08 | 低 | `airport/subscribe/outbound/quic.py:51`；`airport/subscribe/outbound/shadowsocks.py:135-165`；`airport/subscribe/outbound/trojan.py:45-52`。 | 残留未写回规范值：Tuic `ip`、Shadowsocks `plugin-opts`、Trojan `ss-opts.password`（FREE-40-N02 残留） | 已修复 |
| FREE-51-N01 | 高 | `scripts/test_parsers.py:2263-2281`（`_zip15.ZipFile`、`CONCORD_SHA256`、`_install_concord_exe(_exe15)`）；`scripts/main_v2.py:949-1000`；`.github/workflows/ci.yml... | `test_parsers.py` 阶段 15 的 Concord 安装用例只构造 Windows zip，Linux CI 的 `scripts-tests` 必然失败 | 已修复 |
| FREE-51-N02 | 中 | `airport/subscribe/crawl/extract.py:94-101` | `extract_subscribes` 的 `include` 额外提取把前缀匹配当完整 URL，生成截断的伪订阅链接（FREE-41-N15 回归） | 已修复 |
| FREE-51-N03 | 中 | `airport/subscribe/crawl/helpers.py:792-796`、`:808-812`、`:750-838`；`check_status` 判定 `:492-497` | `_looks_like_subscription` 放宽 `https?://`/`ssh://` 后，HTML 片段或纯文本页含 http(s) 行即被判为订阅（FREE-41-N01 回归） | 已修复 |
| FREE-51-N04 | 中 | `airport/subscribe/crawl/helpers.py:500-526`（重点 `:504`、`:513-525`） | `check_status` 对 403 + `"token is error"` 不再判过期，重试后按瞬时失败保留（回归） | 已修复 |
| FREE-51-N05 | 低 | `airport/subscribe/crawl/helpers.py:492-493`、`:630-748`（读超时/OSError/deadline 返回 `b""`）、`:528-536` | `check_status` 读阶段超时/中断与 `<32` 字节短订阅被判过期丢弃，与连接阶段瞬时失败保留不一致 | 已修复 |
| FREE-51-N06 | 低 | `airport/subscribe/crawl/helpers.py:557-601`（重点 `:561-565`、`:601`） | `is_expired` 的 `tolerance` 参数失效（FREE-41-N03 残留） | 已修复 |
| FREE-51-N07 | 低 | `scripts/vpngate_source.py:49-71`、`:96-98` | `vpngate_source._is_public_server` 可被非规范 IPv4 字面量与本地域名绕过（FREE-41-N16 残留） | 已修复 |
| FREE-51-N08 | 低 | `scripts/vpngate_source.py:96`（`port = int(remote.group(2))`）、`:380-390`（`fetch_vpngate_uris` 未捕获 `parse_ovpn_safe` 异常） | `parse_ovpn_safe` 超长端口数字抛 `ValueError`，单条坏行导致整轮 VPNGate 抓取失败 | 已修复 |
| FREE-51-N09 | 低 | `scripts/vpngate_source.py:136-142`、`:183-205` | `_pick` 数值字段仍会被首个非数值字符串遮蔽（FREE-41-N18 残留） | 已修复 |
| FREE-51-N10 | 低 | `airport/subscribe/crawl/helpers.py:199-217` | `decompress_limited` 的 brotli 分支整包解压，无内存上限（FREE-38-N03 残留） | 已修复 |
| FREE-51-N11 | 低 | `airport/subscribe/crawl/helpers.py:705-727` | `_read_subscription_body` 解压失败回退覆盖已解压内容，合法 gzip + 尾部垃圾返回 `None`（FREE-41-N11 回归） | 已修复 |
| FREE-52-N01 | 中 | `collector/Discover/TelegramCollector.cs:473-488`（关键判定 L475-485）；`490-560`（`AddCodeBlockUris` 的 `Flush`/`AddMatches`） | [置信度 高] `IsContinuationLine` 过度过滤续行，换行 URI 被截断/丢失（FREE-42-N01 修复引入的回归） | 已修复 |
| FREE-52-N02 | 中 | `collector/Discover/TelegramCollector.cs:1100-1101, 1169-1170, 1199, 1225-1231`；`collector/Discover/Program.cs:709-760`（`AddLines` 的 `newAdded`）、`961-975`（`m... | [置信度 高] 增量 TG 抓取把旧帖/滚动缓存计入 `newAdded`/`freshNodes`，`ZeroNewStreak`/`RollingCap`/`DensityScore`/`tg-fresh` 失真（FREE-42-N09 修复残留） | 已修复 |
| FREE-52-N03 | 低 | `collector/core/NodeParser.cs:51-57`；调用点 `NodeParser.cs:108`、`TelegramCollector.cs:501, 572` | [置信度 高] `TrimNodeUri` 无条件裁剪 `]`/`}` 并在任意 `](` 处截断，破坏合法 fragment/query 尾部（FREE-42-N05 修复残留） | 已修复 |
| FREE-52-N04 | 低 | `collector/core/NodeParser.cs:787-800`；上游校验 `NodeParser.cs:640-646` | [置信度 中] `GetDedupKey` 对凭据含未编码 `?` 的 URI 返回 `null`（FREE-42-N04 修复引入的 API 行为变化） | 已修复 |
| FREE-52-N05 | 低 | `collector/Discover/TelegramCollector.cs:719-767`（关键 L750-761） | [置信度 高] `IsPublicIpAddress` 仍漏掉 `100:0:0:1::/64` 与 `2001::/23` 更广的 IETF Protocol Assignments 段（FREE-42-N07 修复残留） | 已修复 |
| FREE-52-N06 | 低 | `collector/Discover/Program.cs:385-406` | [置信度 中] `NormalizeTgChannels` 合并大小写重复键时只合并 `LastPostId`，丢弃另一条记录的其余状态（FREE-42-N03 修复残留） | 已修复 |
| FREE-52-N07 | 低 | `collector/Discover/CollectorState.cs:96-100`（同类模式见 `collector/core/FeatureLibrary.cs:88-93`） | [置信度 高] `CollectorStateStore` 损坏备份 `File.Move` 无覆盖/唯一名，备份失败时静默保留损坏文件（FREE-42-N08 修复残留） | 已修复 |
| FREE-52-N08 | 低 | `collector/Discover/Program.cs:44-45, 723-729` | [置信度 中] `AddLines` 为每个多源节点分配 `HashSet<string> ExtraSources`，内存开销随多源节点数增长且无上限（FREE-42-N09 修复引入） | 已修复 |
| FREE-53-N01 | 低 | `web/functions/api/summary.js:46-52`（`collectorDegraded` 在 49）；`web/vite.config.ts:97-103`（`collectorDegraded` 在 100）；`web/functions/_shared.js:250-253`（`com... | [置信度：高] `sourcesDegraded` 把“health 中没有 collector 源”误判为采集器降级，并导致横幅显示“上游源异常 0 个” | 已修复 |
| FREE-53-N02 | 低 | `web/functions/_shared.js:246-248`；对照 `scripts/main_v2.py:687-703`（`_is_collector_state_url`）。 | [置信度：高] `isCollectorSourceUrl` 只做路径子串匹配，未绑定 host/仓库/文件名，比脚本 `_is_collector_state_url` 宽松 | 已修复 |
| FREE-53-N03 | 低 | `web/functions/api/pool.js:28-41`（`isSubscribes` 在 28、`jsonResponse` 参数在 39-41）；`web/functions/_shared.js:330-339`（`jsonResponse` 仅在 `!isPrivate` 时加 ACAO）；`w... | [置信度：中] `/api/pool?tab=subscribes` 改为 private 后不再返回 ACAO，与 `/sub/*` 的 private 响应策略不一致 | 已修复 |
| FREE-53-N04 | 低 | `.github/workflows/ci.yml:59-76`（`web` job）；`web/package-lock.json`（196 处 `registry.npmmirror.com`，0 处 `registry.npmjs.org`）。 | [置信度：中] 新增 CI `web` job 的 `npm ci` 依赖 lockfile 中 196 个 `registry.npmmirror.com` resolved URL | 已修复 |
| FREE-53-N05 | 低 | `web/tests/web.test.mjs:83`（`country.length > 0`）、`:200`（`pnh.rawCount > 0`）、`:312`（`body.pnh.rawCount > 0`）、`:313`（`body.tables.country.length > 0`）、`:316`（... | [置信度：高] 实时数据测试仍断言 `pnh.rawCount > 0`、`sourcesTruncated === false`、`country.length > 0`，collector 故障或源数增长时 CI 会误红 | 已修复 |
| FREE-53-N06 | 低 | `web/src/components/OverviewView.tsx:139`（`tone={healthPct < 50 ? 'warn' : 'ok'}`）；`web/src/components/PipelineBanner.tsx:48`（按 `data.degraded` 显示“部分源降级”）；`w... | [置信度：中] `OverviewView` “上游源健康率” KPI 仍按 `healthPct < 50` 着色，collector 失败时显示绿色 99% 与顶部降级横幅矛盾 | 已修复 |
| FREE-54-N01 | 低 | `.github/workflows/update.yml:22-23`（discover）、`:221-222`（prepare）、`:329-330`（probe-shard）、`:378-379`（merge-export）；推送在 `:511`（`git push origin main`） | update.yml 四个 checkout 未固定 `ref: main`，手动从非 main 分支触发时推送 main 必失败 | 已修复 |
| FREE-54-N02 | 低 | `.github/workflows/sync-myclash.yml:97-118` | sync-myclash.yml `normalize_udp_reject` 不识别引号包裹的规则，上游改引号风格会静默跳过归一化 | 已修复 |
| FREE-54-N03 | 低 | `.github/workflows/sync-myclash.yml:105-110`、`:112-118` | sync-myclash.yml `normalize_udp_reject` 用子串扫描 MATCH 后规则，合法规则会被误判并中止同步 | 已修复 |
| FREE-54-N04 | 低 | `.github/workflows/sync-myclash.yml:135-148` | sync-myclash.yml `normalize_private_ip_duplicate` 只删除第一个 `no-resolve` 之后的普通规则，上游调换顺序时仍会保留重复 | 已修复 |
| FREE-54-N05 | 低 | `.github/workflows/update.yml:105-125`（复制循环）、`:126-149`（回退下载）、`:206-213`（`if: always()` 上传 `runtime/collector/`） | update.yml collector 复制失败回退时未清理 `runtime/collector/` 中已复制/可能截断的新鲜文件 | 已修复 |
| FREE-54-N06 | 低 | `.github/workflows/update.yml:506`、`.github/workflows/sync-myclash.yml:206` | `git rebase -X theirs origin/main` 会静默覆盖 origin/main 上对同一生成文件的并发修改 | 已修复 |

| FREE-55-N02 | 中 | `scripts/main_v2.py:621-625`（`_PeerRecordingHTTPAdapter.proxy_manager_for` 对 `socks*` 直接 `super()`）、`scripts/main_v2.py:572-597`（仅覆盖 HTTP/HTTPS 连接类）、`scripts... | SOCKS 代理未接入对端记录/代理放行，`HTTPS_PROXY=socks5://...` 下所有抓取被 `_assert_public_peer` 判为私有对端拦截 | 已修复 |
| FREE-58-N01 | 中 | `airport/subscribe/discovery.py:890-937`（重点 `:927-934`） | [置信度 高] `AirportCollector._validate` 重复解析域名直接覆盖，丢失先出现记录的 `coupon`/`invite_code` | 已修复 |
| FREE-58-N02 | 中 | `airport/subscribe/mailtm.py:71-98`（重点 `:78-89`）；各提供商 `get_messages`：`:208-269`（RootSh）、`:827-860`（Emailnator）、`:913-947`（TempMailPlus）、`:975-1003`（MailDrop）... | [置信度 高] `monitor_account` 首次抓取部分失败仍以不完整消息建基线，详情失败的邮件后续成功也不会被识别为新邮件（FREE-48-N08 残留） | 已修复 |
| FREE-59-N01 | 中 | `airport/subscribe/merge_shards.py:165-170`（`_NOTICE_STUB_RE`）、`:182`、`:207`、`:215`、`:221`；`airport/subscribe/pool_helpers.py:21-26`（`NOTICE_STUB_RE`）、`:232`。 | 公告正则 `旧服务器.*停运` / `if it times out.*maintenance` 二次方回溯，2MB 恶意响应可占用健康检查线程约 18 分钟 | 已修复 |
| FREE-59-N02 | 中 | `airport/subscribe/utils.py:98-113`（`safe_urlopen`）、`:54-67`（`_SafeRedirectHandler`）、`:41-51`（`_validate_url_with_retry`）；`airport/subscribe/urlvalidator.py:... | `safe_urlopen` 校验与连接各自解析 DNS，无 IP 固定/对端 IP 校验，DNS rebinding 可绕过 SSRF 守卫 | 已修复 |
| FREE-59-N03 | 中 | `airport/subscribe/merge_shards.py:280-295`（`safe_urlopen(req, timeout=12)` + `resp.read(2 * 1024 * 1024)`）；`airport/subscribe/utils.py:271-374`（`http_get` 的... | `check_sub_health` / `http_get` 只有单次 socket 超时、无总 deadline，慢滴流响应可长期占用线程 | 已修复 |
| FREE-59-N04 | 中 | `airport/subscribe/renewal.py:713`（`used = _to_float(data.get("d", 0), 0.0) or 0.0`）、`:715`（`used_rate`）。 | `renewal.get_subscribe_info` 只用 `d` 计算已用流量，忽略上传 `u`，`used_rate` 被低估 | 已修复 |
| FREE-59-N05 | 中 | `airport/subscribe/renewal.py:787-797`（`trade_no = fetch(...)`、`if trade_no: payment(...)`）、`:798-836`（随后继续 reset/renew 下单与支付）。 | `renewal.flow` 支付待处理订单后继续创建并支付新订单，可能重复续期/重复扣款 | 已修复 |
| FREE-59-N06 | 中 | `airport/subscribe/workflow.py:178-195`（`find_existing`）、`:197-204`（`_merge_task`）；`airport/subscribe/pipeline.py:107-153`（`assign_sites` 去重调用）。 | `workflow.find_existing` / `_merge_task` 不比较也不合并 `renew`，同域名/同订阅的多个续期账号被静默丢弃 | 已修复 |
| FREE-59-N07 | 中 | `airport/subscribe/workflow.py:221-243`（`judge_exists` 的 renew 分支）、`:255-275`（合并块）。 | `workflow.merge_config` 合并 renew 站点时只保留先出现站点的账号与套餐字段，交集外的账号/字段丢失 | 已修复 |
| FREE-59-N08 | 中 | `airport/subscribe/pipeline.py:59-63`（`count` 计算）、`:89-93`（uris/proxies 分支 `jobs(...)[0]`）。 | `pipeline.assign_sites` 用续期账号数覆盖订阅数，且 uris/proxies 分支只取第一个续期账号 | 已修复 |
| FREE-59-N10 | 中 | `airport/subscribe/pool_helpers.py:192-225`（`clash_proxy_names`）；调用点 `merge_shards.py:176-188`（`_check_clash`）、`pool_helpers.py:228-232`（`_has_real_clash_pro... | `pool_helpers.clash_proxy_names` 行扫描器把嵌套 `name:` 当代理名、多行 flow 只读第一项（FREE-49-N03 回归） | 已修复 |
| FREE-60-N01 | 中 | `airport/subscribe/outbound/snell.py:59-65`；`airport/subscribe/outbound/common.py:235-251`（`finalize_auth`）。 | [置信度 高] Snell v6 `psk` 长度在 `finalize_auth` trim 之前校验，11 字节 psk 通过校验后 mihomo 拒绝 | 已修复 |
| FREE-60-N02 | 中 | `airport/subscribe/outbound/hysteria.py:45-47`。 | [置信度 高] Hysteria v1 校验了不存在的 `disable_mtu_discovery`，漏掉真实字段 `disable-mtu-discovery` | 已修复 |
| FREE-60-N03 | 中 | `airport/subscribe/outbound/hysteria.py:24-30`（`_traffic_positive`）、`:38-41`；`airport/subscribe/outbound/common.py:340-356`（`verify_traffic`）。 | [置信度 高] Hysteria v1 `up`/`down` 流量格式校验与 mihomo `StringToBps` 不一致，常见写法通过校验但 `Speed()` 报错 | 已修复 |
| FREE-60-N04 | 中 | `airport/subscribe/outbound/mieru.py:24-33`；`airport/subscribe/outbound/common.py:124-145`。 | [置信度 高] Mieru `port-range` 用通用端口段校验，接受 mihomo `Sscanf("%d-%d")` 无法解析的格式；`traffic-pattern` 未校验 | 已修复 |
| FREE-60-N05 | 中 | `airport/subscribe/outbound/common.py:90-122`（`check_ports`）、`:124-145`（`parse_port_ranges`）、`:385-430`（`verify_hop_interval`）；`airport/subscribe/outbound/hy... | [置信度 高] `parse_port_ranges`/`check_ports` 接受非字符串 `ports` 与 Unicode 数字，`verify_hop_interval` 无 uint64 上限 | 已修复 |
| FREE-60-N06 | 中 | `airport/subscribe/outbound/vpn.py:197-228`（`MasqueVerifier`）、`:30-45`（`_valid_base64_key`）。 | [置信度 高] Masque `ip-stack` schema 错位，`private-key`/`public-key` 未校验 ECDSA DER（FREE-40-N05 修复残留） | 已修复 |
| FREE-60-N07 | 中 | `airport/subscribe/outbound/vpn.py:150-195`（`OpenVPNVerifier`）。 | [置信度 高] OpenVPN 校验缺口：CA/证书非 PEM、`dev`/`key-direction`/`tls-auth`/`tls-crypt`/负数时间/`ip-stack` 均未拦截 | 已修复 |
| FREE-60-N08 | 中 | `airport/subscribe/outbound/sudoku.py:21-91`。 | [置信度 高] Sudoku 校验了不存在的 `padding-min`/`padding-max`，漏掉真实 `padding-rate` 与 `http-mask*`/`server-key` 等字段（FREE-8-47 残留） | 已修复 |
| FREE-60-N09 | 中 | `airport/subscribe/outbound/vless.py:63-102`；`airport/subscribe/outbound/vmess.py:25-95`；`airport/subscribe/outbound/trojan.py:15-54`；`airport/subscribe/outb... | [置信度 高] VLESS/VMess/Trojan/AnyTLS 安全模式未校验互斥、未校验 `requires TLS`，且 VLESS/VMess/Trojan 完全未校验 `shadow-tls-opts`/`restls-opts`/`jls-opts` | 已修复 |
| FREE-60-N10 | 中 | `airport/subscribe/outbound/vless.py:28-60`（`verify_vless_encryption`）。 | [置信度 高] VLESS `encryption` 的 padding 段未校验格式与约束，且无密钥段也通过（FREE-8-53 残留） | 已修复 |
| FREE-60-N11 | 中 | `airport/subscribe/outbound/vpn.py:30-148`（`_normalize_cidr_field`、`WireGuardVerifier`）、`:197-242`（`MasqueVerifier`）。 | [置信度 高] WireGuard/Masque 本地地址接受多 CIDR 逗号/列表，WireGuard `peers` 非列表、peer `pre-shared-key`/`reserved`、`ip-stack` 未校验 | 已修复 |
| FREE-60-N12 | 中 | `airport/subscribe/outbound/ssh.py:13-32`。 | [置信度 高] SSH `private-key`/`host-key` 未校验，任意非空字符串通过后 mihomo 读文件/解析失败 | 已修复 |
| FREE-60-N13 | 中 | `airport/subscribe/outbound/shadowsocks.py:110-197`；`airport/subscribe/outbound/trojan.py:33-54`。 | [置信度 高] Shadowsocks 插件 opts 与 `udp-over-tcp-version` 未校验；Trojan `ss-opts` 接受 mihomo `PickCipher` 不支持的 cipher | 已修复 |
| FREE-61-N01 | 中 | `airport/subscribe/crawl/helpers.py:777-781`、`:833-834` | `_looks_like_subscription` 的 HTML 标签检测误杀含 HTML 注释头/节点名的合法订阅（FREE-51-N03 修复回归） | 已修复 |
| FREE-61-N02 | 中 | `airport/subscribe/crawl/helpers.py:812-821`、`:849-858`；`airport/subscribe/airport.py:1000-1012` | `_looks_like_subscription` 仍把“单行/全行 http(s) URL（带端口或 userinfo）”的纯文本页判为订阅（FREE-51-N03 残留） | 已修复 |
| FREE-61-N03 | 中 | `airport/subscribe/crawl/extract.py:94-106`（重点 `:99`、`:102`） | `extract_subscribes` 的 `include` 扩展提取分隔符不全：漏提 `:`/`=`/反引号前缀 URL，并把逗号/分号/竖线分隔的多条 URL 合并成一条（FREE-51-N02 修复回归） | 已修复 |
| FREE-61-N04 | 中 | `scripts/vpngate_source.py:49-77`（重点 `:54-67`） | `vpngate_source._is_public_server` 仍可被解析到回环/内网的域名绕过（FREE-51-N07 残留） | 已修复 |
| FREE-62-N01 | 中 | `collector/Discover/TelegramCollector.cs:1273-1290`（`promote` L1275、`Status = "cooldown"` L1288）；相关：`429`（`if (isTrial) return 1;`）、`657-668`（`ExtractPostNod... | [置信度 高] trial 提升改用 `dedupFresh` 导致 `prevMax > 0` 的候选频道被误判 `low density` 进入 72h cooldown（FREE-52-N02 修复引入的回归） | 已修复 |
| FREE-62-N02 | 中 | `collector/Discover/TelegramCollector.cs:153-155`（`MsgTextOpenRegex`）、`436-471`（`ExtractMsgTextBlocks`）、`590-641`（`ExtractMessageNodes`）、`657-668`（`ExtractPo... | [置信度 高] `ExtractMsgTextBlocks` 未排除回复预览块，引用旧帖的节点/订阅链接被当作新帖内容（新发现） | 已修复 |
| FREE-62-N03 | 中 | `collector/Discover/TelegramCollector.cs:490-517`（关键 L510-511；hash 分支 L502-509）。 | [置信度 高] `IsContinuationLine` 先拒绝非 ASCII 续行，换行 URI 的中文 fragment 续行导致节点整条丢失（FREE-52-N01 修复残留） | 已修复 |
| FREE-55-N01 | 低 | `scripts/main_v2.py:514-537`（`_record_connection_peer`，L533–535 `req` 映射）、`scripts/main_v2.py:540-549`（`_set_peer_request`）、`scripts/main_v2.py:552-569`（`_ge... | `_record_connection_peer` 把线程内上一次 `http_get` 的 URL 映射到后续任意连接，`_PEER_RECORD.request` 未清理导致对端记录被 DoH/rDNS/Scamalytics/VPNGate 连接覆盖 | 已修复 |
| FREE-55-N03 | 低 | `scripts/main_v2.py:726-729`（`_is_safe_public_url` 调用 `_getaddrinfo_timeout(host, timeout=3.0)`）、`scripts/main_v2.py:2494`（`_DNS_RESOLVE_SEM = threading.Sema... | `_is_safe_public_url` 复用 `_getaddrinfo_timeout` 的 16 槽共享信号量，慢/挂起 DNS 可耗尽信号量让所有抓取 fail-closed；代理路径每请求重复 DNS | 已修复 |
| FREE-55-N04 | 低 | `scripts/main_v2.py:1174-1206`（循环 L1186–1201，`if expected_core and core == expected_core: actual_line, actual_core = ln, core; break`）。 | `_verify_concord_exe` 的精确版本匹配会命中非 concord 行，忽略同输出中的预发布 concord 行 | 已修复 |
| FREE-55-N05 | 低 | `scripts/main_v2.py:199-206`（`_safe_latency_ms`）、`scripts/main_v2.py:1426-1441`（`_normalize_node_fields` L1439–1440）、范围外 `compute_node_score` L4957–4960（`lat... | `_safe_latency_ms` 不拒绝超大整数，`_normalize_node_fields` 保留后 `compute_node_score` 的 `_safe_int_field` 回退 0 给出最高延迟分 | 已修复 |
| FREE-55-N06 | 低 | `scripts/main_v2.py:2776-2779`（`t_proto = str((outbound or {}).get("proto") or "").lower()`）、`scripts/main_v2.py:2802`（`ex.map(_knock, chunk)` 无逐项隔离）；调用点 `_m... | `prefilter_candidates._knock` 仍假设 `outbound` 为 dict，畸形 shard/候选会抛 `AttributeError` 中止整轮预检 | 已修复 |
| FREE-55-N07 | 低 | `scripts/main_v2.py:800-803`（`via_proxy = _response_via_proxy(r) or bool(isinstance(peer_record, dict) and peer_record.get("proxy")); if via_proxy and _is_sa... | `_assert_public_peer` 的代理放行分支把 SSRF 对端校验降级为本地 DNS 校验，DNS rebinding/split-horizon 下可经代理访问内网 | 已修复 |
| FREE-56-N01 | 低 | `scripts/main_v2.py:3975`（`org_lower = (org or "").lower()`）、`4538`（`org = r.get("exit_asn_org_online")`）、`4568`（`net_type = r["net_type"]`）、`4592–4600`（`ite... | [置信度: 高] `classify_and_export` / `classify_network_type` 对 `org` 非字符串仍抛 `AttributeError`；`net_type` 非字符串/不可哈希泄漏到下游 `by_type`（FREE-46-N07 残留） | 已修复 |
| FREE-56-N02 | 低 | `scripts/main_v2.py:3636–3642`（`for r in test_results: ... _normalize_node_fields(r); if deadline_ts and time.time() >= deadline_ts: break`）、`3684–3720`（`ali... | [置信度: 高] `chain_retest` 初筛 deadline `break` 后，后续未归一化 dict 仍进入 relay 选择，缺字段/不可哈希字段会崩溃（FREE-46-N07 残留） | 已修复 |
| FREE-56-N03 | 低 | `scripts/main_v2.py:3784–3790`（`if batch_ok: for item in batch: k = key_for_raw.get(item[0]); if k: tested_keys.add(k)`）。 | [置信度: 高] `chain_retest` 在 `test_batch_nodes` 返回部分结果时仍把整批候选记入 `tested_keys`，未实际复测的家宽候选被误标 `_chain_failed`（FREE-46-N03 残留） | 已修复 |
| FREE-56-N04 | 低 | `scripts/main_v2.py:3746`（`key_for_raw[r["raw"]] = k`）、`3786`（`key_for_raw.get(item[0])`）、`3791`（`key_for_raw.get(recheck.get("raw"))`）。 | [置信度: 高] `chain_retest` 的 `key_for_raw` 以 `raw` 为键，重复/空 `raw` 导致通过/失败归属错位 | 已修复 |
| FREE-56-N05 | 低 | `scripts/main_v2.py:4809–4818`（stage 2 晋升循环只检查 `id(n) not in res_set_cur`、`not chain_failed`、`net_type in ("residential","mobile")`、`confidence >= 60`）。 | [置信度: 高] `classify_and_export` IPPure 二段晋升未复检家宽延迟/速度门槛，环境变量覆盖阈值顺序时漏网 | 已修复 |
| FREE-56-N06 | 低 | `scripts/main_v2.py:5035–5047`（`mh_spd_`）、`5287–5299`（`mh_ipp_`）、`5461–5473`（`mh_ai_`）。 | [置信度: 高] `probe_top_nodes_speed` / `probe_nodes_ippure` / `probe_residential_ai_unlock` 配置写入失败时 `home_dir` 临时目录泄漏 | 已修复 |
| FREE-57-N01 | 低 | `scripts/main_v2.py:7468-7470`；调用方 `run_stage_probe` L7746、`run_stage_merge` L7844/L7931。 | `_read_json_gz` 读取分片/结果/meta 无解压后大小上限 | 已修复 |
| FREE-57-N02 | 低 | `scripts/main_v2.py:6860-6874`。 | `verify_output_artifacts` 对 YAML 中不可哈希 `name`/`proxies` 引用抛 `TypeError` | 已修复 |
| FREE-57-N03 | 低 | `scripts/main_v2.py:6899-6918`（可选 YAML 循环只处理 `os.path.isfile` 为真的文件）、`scripts/main_v2.py:6946-6949`（子目录不存在直接 `continue`）。 | `verify_output_artifacts` 不校验 `concord.yaml` 与三个国家子目录存在性 | 已修复 |
| FREE-57-N04 | 低 | `scripts/main_v2.py:7750-7757`（probe 行解析）、`scripts/main_v2.py:7938-7955`（merge 汇总循环）、`scripts/main_v2.py:7967-7973`（dedup 回填）。 | 分片输入/结果字段类型损坏仍会中断 probe/merge（FREE-46-N07 残留） | 已修复 |
| FREE-57-N05 | 低 | `scripts/main_v2.py:7828-7833`（merge `_write_run_status` 先置 `status_state["last"]` 再写文件、忽略返回值）、`scripts/main_v2.py:8105-8108`（外层 `except` 依据 `last` 决定是否补写 `f... | 终态状态写入失败时 `last_run_status.json` 停留在 `running` | 已修复 |
| FREE-57-N06 | 低 | `scripts/main_v2.py:7848-7861`（`_meta_int` 缺失返回默认 0、允许 0）、`scripts/main_v2.py:7875-7882`（`raw_source_counts` 允许任意 float）、`scripts/main_v2.py:7900`/`7960`（`ma... | merge meta 校验缺口：缺失/0 `shard_count` 绕过门禁、`raw_source_counts` 接受 NaN/Infinity、超大整数溢出 | 已修复 |
| FREE-57-N07 | 低 | `scripts/main_v2.py:6991-6999`（逐条 `except (TypeError, ValueError)`）、`scripts/main_v2.py:7001-7002`（外层 `except Exception: return {}`）；`update_residential_stat... | `load_residential_state` 单条 Infinity/NaN 仍丢弃整个家宽记忆池（FREE-5-16/FREE-26-N06 残留） | 已修复 |
| FREE-57-N08 | 低 | `scripts/main_v2.py:7617-7619`（第一个循环有 `if not isinstance(r, dict): continue`）、`scripts/main_v2.py:7669-7671`（第二个循环直接 `r.get("mitm_risk")`）。 | `_enrich_shard_alive` 第二个循环缺少 `isinstance(r, dict)` 守卫（423503f6 守卫残留） | 已修复 |
| FREE-57-N09 | 低 | `scripts/main_v2.py:7625-7627`；同类 `classify_and_export` L4541–4543（范围外）。 | `_enrich_shard_alive` 对 `exit_asn_online` 字符串 `int()` 无异常保护 | 已修复 |
| FREE-57-N10 | 低 | `scripts/main_v2.py:5590-5592`（`cc = item.get("country") or "OTHER"; flag = get_country_flag(cc)`）、`get_country_flag` L463–464（`country_code.upper()`）；`expor... | `make_node_name`/`export_all` 对非字符串 `country` 未归一化，节点被静默跳过 | 已修复 |
| FREE-58-N03 | 低 | `airport/subscribe/airport.py:524-529`（重点 `:527-529`）；对照 `:827-828`、`utils.py:340` | [置信度 高] `AirPort.register` 未捕获 `http.client.HTTPException`，读响应体协议异常不重试 | 已修复 |
| FREE-58-N04 | 低 | `airport/subscribe/airport.py:783-789` | [置信度 高] `AirPort._fetch_text` 本地 `file:///` 分支未捕获 `UnicodeDecodeError`/`OSError`，且无大小上限 | 已修复 |
| FREE-58-N05 | 低 | `airport/subscribe/discovery.py:712-716`；`airport/subscribe/utils.py:98-110` | [置信度 高] `BackendResolver._fetch_path` 的 `URLError` 分类对真实 `safe_urlopen` 错误失效：DNS/SSRF 重试、超时/SSL 反而不重试（FREE-48-N03 残留） | 已修复 |
| FREE-58-N06 | 低 | `airport/subscribe/mailtm.py:805-825`（Emailnator）、`:188-206`（RootSh）；对照已修的 `MailTM._make_account_request` `:473-528` | [置信度 高] `Emailnator.get_account` / `RootSh.get_account` 将响应解析放在重试 `try` 内，200 非 JSON 会重复创建临时邮箱/账号 | 已修复 |
| FREE-58-N07 | 低 | `airport/subscribe/discovery.py:515-522` | [置信度 高] `TelegramSource._page_urls` 页数估算偏高，生成 `?before=0` 等无效页，clamp 到 50 时可能漏最旧一页（FREE-48-N07 残留） | 已修复 |
| FREE-58-N08 | 低 | `airport/subscribe/collect.py:517-519`（`len(nodes) <= 0`）、`:606-610`（`len(records) == 0`）、`:679-680`（正常 cleanup）；`workflow.py:143-155` | [置信度 高] `collect.aggregate` 多个提前 `sys.exit` 路径跳过 `workflow.cleanup`，残留 `config.yaml`/`generate.ini`/`proxies.yaml`（FREE-7-20 残留） | 已修复 |
| FREE-58-N09 | 低 | `airport/subscribe/mailtm.py:634-643`、`:678-687` | [置信度 高] `MOAKT.NoRedirect` 只覆写 `http_error_302`，301/303/307/308 仍被跟随且绕过 `safe_urlopen` 的 SSRF 校验 | 已修复 |
| FREE-58-N10 | 低 | `airport/subscribe/discovery.py:227` | [置信度 中] `_extract_direct_sub_candidates_from_html` 非贪婪匹配到第一个 `</div>`，消息含嵌套 `<div>` 时后续订阅链接漏检 | 已修复 |
| FREE-58-N11 | 低 | `airport/subscribe/collect.py:110-117`；`airport/subscribe/discovery.py:171-181` | [置信度 高] Gist 内容未去 BOM，`load_exist` 首行订阅 URL 漏匹配、`parse_records` 保留 BOM 域名（FREE-48-N11 残留） | 已修复 |
| FREE-58-N12 | 低 | `airport/subscribe/collect.py:180-196` | [置信度 高] `collect.assign` 本地 `domains.txt` 存在但为空/损坏时不回退 repo/Gist，`--skip-discover` 分片空跑 | 已修复 |
| FREE-58-N13 | 低 | `airport/subscribe/airport.py:319-333` | [置信度 高] `AirPort.get_register_require` 首次返回非空非 JSON 时不尝试 `ANOTHER_API_PREFIX`，非标准前缀面板被误判 | 已修复 |
| FREE-59-N09 | 低 | `airport/subscribe/workflow.py:331-355`（L350 `if item.errors < expire and not item.debut`）；`airport/subscribe/pipeline.py` 已无 `errors += 1`（FREE-7-27 移除）。 | `workflow.refresh` 对失效站点从不递增 `errors`，`errors < expire` 过期机制失效 | 已修复 |
| FREE-59-N11 | 低 | `airport/subscribe/pool_helpers.py:242-243`（`if _NODE_SCHEME_RE.search(text): return True`）、`:252-253`（base64 解码后同样直接 True）；调用点 `discovery.py:293`（`probe_dir... | `pool_helpers.is_subscription_body` 对仅公告 URI 订阅仍返回 True，与 merge 健康检查判定不一致 | 已修复 |
| FREE-59-N12 | 低 | `airport/subscribe/merge_shards.py:218-228`（`frag` 仅取 `#` 后内容，vmess 无 fragment）；`pool_helpers.py:242-243`。 | `_check_subscription_nodes` 只检查 URI fragment，vmess 节点名（base64 JSON `ps`）与 query/path 中的公告文本可绕过 | 已修复 |
| FREE-60-N14 | 低 | `airport/subscribe/outbound/transport.py:180-342`；`airport/subscribe/outbound/tunnel.py:12-42`；`airport/subscribe/outbound/quic.py:80-107`；`airport/subscribe... | [置信度 高] 传输层/协议嵌套字段未校验：XHTTP headers 类型、`max-receive-buffer-per-stream`、session、`stream-one`+download、gRPC/MKCP/Mekya 数值、TrustTunnel ALPN/QUIC 等 | 已修复 |
| FREE-60-N15 | 低 | `airport/subscribe/outbound/overlay.py:17-74`。 | [置信度 高] Overlay 校验缺口：EasyTier `peers` 接受 dict、`network-name` 过严；Tailscale `advertise-tags`、ZeroTier `identity-secret`/MTU/planet/orbit 未校验 | 已修复 |
| FREE-60-N16 | 低 | `outbound/anytls.py:18-22`；`outbound/snell.py:110-135`；`outbound/shadowsocks.py:151-165`；`outbound/trojan.py:46-53`；`outbound/vless.py:79-85`；`outbound/vpn.p... | [置信度 高] 过严拒绝 mihomo 合法配置：AnyTLS/Snell/SS 的 shadow-tls 字段、Trojan `ss-opts.method`、VLESS 短 flow、OpenVPN 仅用户名、Masque l4proxy、Rematch 空串等 | 已修复 |
| FREE-60-N17 | 低 | `airport/subscribe/utils.py:153-179`；`airport/subscribe/utils.py:217-269`（`_decompress_http_content`）。 | [置信度 高] `_decompress_zlib_limited` 多成员 gzip 遇到损坏/截断的第二个 member 时丢弃第一个 member（FREE-50-N04 修复引入的回归） | 已修复 |
| FREE-60-N18 | 低 | `airport/subscribe/outbound/common.py:71-88`（`_parse_port`）；`airport/subscribe/outbound/vmess.py:50-70`（`alterId`）。 | [置信度 高] `_parse_port` 对 Unicode 上标数字抛 `ValueError`；VMess `alterId` 同样 | 已修复 |
| FREE-60-N19 | 低 | `airport/subscribe/outbound/hysteria.py:42-43`、`:50-56`、`:71-78`。 | [置信度 高] Hysteria v1 接受 mihomo 不存在的 `auth_str` 别名；`auth: ""` 与 `auth-str` 并存被误拒；`obfs-protocol` 未校验 | 已修复 |
| FREE-60-N20 | 低 | `airport/subscribe/outbound/tls.py:30-67`。 | [置信度 高] `verify_reality_opts` 未校验 `support-x25519mlkem768` 布尔类型；空 `reality-opts` 被过严拒绝 | 已修复 |
| FREE-60-N21 | 低 | `airport/subscribe/outbound/common.py:253-260`（`quote_numeric_fields`）；`airport/subscribe/outbound/tunnel.py:30-42`（`GostRelayVerifier`）。 | [置信度 高] GostRelay `quote_numeric_fields` 对 bool 用户名/密码不处理，bool 原样输出导致 mihomo `decodeString` 报错 | 已修复 |
| FREE-61-N05 | 低 | `airport/subscribe/crawl/helpers.py:552-560` | `is_expired` 参数归一化在 `try` 之外，`remain`/`spare_time`/`tolerance` 为 `None` 或非数值时直接抛 `TypeError` | 已修复 |
| FREE-61-N06 | 低 | `airport/subscribe/crawl/helpers.py:651-654`、`:699-737` | `_read_subscription_body` 不处理 raw deflate 与 brotli，`check_status` 会把这类订阅判为过期 | 已修复 |
| FREE-61-N07 | 低 | `scripts/vpngate_source.py:111-118`（重点 `:112`） | `parse_ovpn_safe` 在 `proto` 缺失时默认 `tcp`，与 OpenVPN 默认 `udp` 不符（FREE-9-20 残留） | 已修复 |
| FREE-61-N08 | 低 | `scripts/vpngate_source.py:98`、`:104-109` | `parse_ovpn_safe` 的端口正则接受 `1194.5`/`1194abc` 这类畸形端口 | 已修复 |
| FREE-61-N09 | 低 | `scripts/vpngate_source.py:381-384`、`:434`、`:449` | `fetch_vpngate_uris` 在解析行数超过 5000 时，返回的 URI 可能已被 `_VPNGATE_REGISTRY` 淘汰，`parse_vpngate_uri` 返回 `None` | 已修复 |
| FREE-61-N10 | 低 | `scripts/test_parsers.py:2027-2036`、`:2552-2569` | `test_parsers.py` 阶段 12 的最小 `utils` stub 被缓存进 `config.models`/`config.parse`，阶段 14 的配置用例实际未覆盖字符串字段 | 已修复 |
| FREE-61-N11 | 低 | `scripts/test_parsers.py:2311` | `test_parsers.py` 阶段 14 分配两个真实保留端口后未释放 | 已修复 |
| FREE-61-N12 | 低 | `scripts/vpngate_source.py:246-252`、`:261-262`、`:274` | `fetch_vpngate_rows` 的 deadline 可被超出最多 0.4s，且响应体无大小上限 | 已修复 |
| FREE-61-N13 | 低 | `airport/subscribe/crawl/extract.py:18` | `extract.py` 的 `SUB_REGEX` 仍截断超过 64 位的 token 并丢失后续 query（FREE-9-07 残留） | 已修复 |
| FREE-61-N14 | 低 | `airport/subscribe/crawl/helpers.py:494-506` | `check_status` 对非 UTF-8/压缩的 `HTTPError` 响应体解码失败，`"token is error"` 语义失效 | 已修复 |
| FREE-61-N15 | 低 | `airport/subscribe/crawl/channels/page.py:68` | `PageChannel.fetch` 失败日志直接打印完整目标 URL（可能含订阅 token） | 已修复 |
| FREE-61-N16 | 低 | `airport/subscribe/crawl/helpers.py:283-286` | `load_records` 读取本地 `file:///` 记录文件无大小上限 | 已修复 |
| FREE-61-N17 | 低 | `scripts/vpngate_source.py:351-354` | `update_vpngate_state` 写入失败时遗留 `.tmp.<pid>` 临时文件 | 已修复 |
| FREE-61-N18 | 低 | `scripts/vpngate_source.py:416`、`:420` | `fetch_vpngate_uris` 对非字符串 `host`/`country_short` 直接 `.lower()`/`.upper()`，单行异常会中断整轮 | 已修复 |
| FREE-62-N04 | 低 | `collector/core/NodeParser.cs:51-72`（L71 `TrimEnd`；L66-70 `}` 分支）。 | [置信度 高] `TrimNodeUri` 仍无条件裁剪尾部 `. , ; ' " )` 与无 `{` 的 `}`，Markdown 非 http(s) 后缀残留（FREE-52-N03 修复残留） | 已修复 |
| FREE-62-N05 | 低 | `collector/core/NodeParser.cs:814-836`（L814 条件）。 | [置信度 高] `GetDedupKey` 回退循环在 `atIdx < 0` 时无条件触发，hysteria query 中的 `@host:port` 覆盖真实主机（FREE-52-N04 修复残留/新边界） | 已修复 |
| FREE-62-N06 | 低 | `collector/Discover/TelegramCollector.cs:776-828`（L778 `IsIPv4MappedToIPv6`；L800-801 `::/96` 检查）。 | [置信度 高] `IsPublicIpAddress` 仍放行 IPv4-translated `::ffff:0:0:0/96`（FREE-52-N05 修复残留） | 已修复 |
| FREE-62-N07 | 低 | `collector/Discover/Program.cs:416-450`（L433-449 合并字段；L407-414 `TgStatusRank`）。 | [置信度 高] `NormalizeTgChannels` 合并大小写重复键时未合并 `LastOkEpoch`/`LastFailEpoch`，cooldown 频道可能无法恢复（FREE-52-N06 修复残留） | 已修复 |
| FREE-62-N08 | 低 | `collector/core/GitHubService.cs:244-265`（L259）。 | [置信度 中] 受限模式下配置镜像失败后不回退直连（休眠路径） | 已修复 |
| FREE-63-N01 | 低 | `web/functions/_shared.js:249-251`（`if (url.startsWith('collector://')) return true`）；`web/functions/_shared.js:263-267`（`computePnh` 使用该函数）；`web/functions/a... | [置信度：高] `isCollectorSourceUrl` 的 `collector://` 分支仍放行任意字符串（N02 修复残留） | 已修复 |
| FREE-63-N02 | 低 | `web/functions/_shared.js:343-353`（`jsonResponse` 仅在 `!isPrivate` 时加 `Access-Control-Allow-Origin`）；`web/functions/api/pool.js:44`；`web/functions/api/summary... | [置信度：高] `/api/*` 的 private 502 错误响应仍不带 ACAO，`/api/pool?tab=subscribes` 错误响应还缺 `Vary: X-Sub-Key`（N03 修复残留） | 已修复 |
| FREE-63-N03 | 低 | `web/src/components/OverviewView.tsx:139`（`tone={data.degraded // healthPct < 50 ? 'warn' : 'ok'}`）；`web/functions/api/summary.js:54`（`degraded = fetchFailed... | [置信度：中] `OverviewView` 源健康 KPI 按整个 `degraded` 着色，README/机场池失败但源健康 100% 时也显示 warn（N06 修复过宽） | 已修复 |
| FREE-63-N04 | 低 | `web/functions/_shared.js:205-206`（`const codeMatch = txtPath.match(/([A-Z]+)\.txt$/)`；`const code = rawName.includes('合计') ? 'ALL' : codeMatch ? codeMatch[1... | [置信度：高] `parseReadmeTables` 只从 TXT 路径推导地区 code，TXT 缺失时 YAML 链接会指向 `OTHER` | 已修复 |
| FREE-63-N05 | 低 | `web/src/components/Sidebar.tsx:42`（`onClick={onOpenCommand}` 无禁用）；`web/src/App.tsx:129-136`（`<Sidebar ... onOpenCommand={() => setCmdOpen(true)} />`）；`web/s... | [置信度：高] 侧栏“快速搜索…”按钮在 `data` 为空时仍会打开命令面板，数据加载后突然弹出（FREE-11-14 修复残留） | 已修复 |
| FREE-63-N06 | 低 | `web/src/components/SourcesView.tsx:181-201`（`poolTab === 'subscribes'` 时无条件渲染表单与“默认脱敏，输入 SUB_KEY 解锁网关视图”）；`web/functions/api/summary.js:83`（`keyProtected: B... | [置信度：高] 未配置 `SUB_KEY` 时 `SourcesView` 仍提示输入 SUB_KEY 解锁，但服务端 fail-closed 永远脱敏 | 已修复 |
| FREE-63-N07 | 低 | `web/functions/api/summary.js:68-69`（`rawUnique: health.total_raw_unique // 0`、`sourcesOk: health.ok_sources // 0`）；对照 `:49-50`（`failedSources = Number(...) ... | [置信度：中] `summary.js` 的 `rawUnique`/`sourcesOk` 未做 Number 归一化，与 `failed_sources`/`total_sources` 不一致 | 已修复 |
| FREE-63-N08 | 低 | `web/tests/web.test.mjs:322`（`assert.equal(body.sourcesTruncated, health.sources.length > 140)`）、`:457-458`（`assert.equal(body.sources.length, 140)`）；实现 `web... | [置信度：高] 测试把 `MAX_SOURCES=140` 写死，改常量会误红（N05 修复残留） | 已修复 |
| FREE-64-N01 | 低 | `.github/workflows/sync-myclash.yml:114-128` | sync-myclash.yml `normalize_udp_reject` 在 UDP 规则位于 MATCH 之后且为文件最后一行（无结尾换行）时把两条规则拼成一行，静默产出损坏模板 | 已修复 |
| FREE-64-N02 | 低 | `.github/workflows/update.yml:135-163` | update.yml collector 回退下载直接写入 `runtime/collector/`，gh 下载中途失败会留下截断文件并被 `PRESENT` 当作有效池 | 已修复 |
| FREE-64-N03 | 低 | `.github/workflows/update.yml:495-507` | update.yml merge-export 的调试 artifact 上传位于提交之前且无 `continue-on-error`，上传失败会跳过提交 | 已修复 |
| FREE-64-N04 | 低 | `.github/workflows/sync-myclash.yml:97-99`、`:130-131` | sync-myclash.yml 两个归一化正则不识别引号内尾随空白/额外选项，格式变化时静默跳过 | 已修复 |
| FREE-64-N05 | 低 | `airport/requirements.txt:3` | airport/requirements.txt 的 `pycryptodomex` 在仓库内无任何引用 | 已修复 |

| FREE-65-N01 | 高 | `scripts/main_v2.py:528-558`（`_record_connection_peer`）、`scripts/main_v2.py:648-658`（`_PeerSOCKSConnection`/`_PeerSOCKSHTTPSConnection._new_conn`）、`scripts/m... | `socks5h://`/`socks4a://` 代理下所有域名目标抓取被 `_assert_public_peer` 误杀（FREE-55-N02 修复回归/不完整） | 已修复（67c4fd9b） |
| FREE-65-N02 | 中 | `scripts/main_v2.py:528-558`、`scripts/main_v2.py:648-658`、`scripts/main_v2.py:852-865`、`scripts/main_v2.py:868-900`。 | SOCKS 对端记录把目标地址当代理地址，`_proxy_peer_allowed` 校验对象错误（远程代理策略失效/回环目标放行） | 已修复（67c4fd9b） |
| FREE-65-N03 | 中 | `scripts/main_v2.py:3047`（`_resolve_front_proxy` 无效分支 `print_once("_FRONT_INVALID", f"... {front[:80]}")`）、`scripts/main_v2.py:3094`（`_resolve_test_relay` 启用... | `FRONT_PROXY` 凭据在日志中明文泄露 | 已修复（67c4fd9b） |
| FREE-65-N04 | 中 | `scripts/main_v2.py:1385-1388`（`_query_dict`）、`scripts/main_v2.py:1485`（`parse_vless` 正则）、`scripts/main_v2.py:1636`（`parse_trojan`）、`scripts/main_v2.py:1731`... | `_query_dict` 对 `/path?query` 形式 URI 仍丢失首个 query 参数（FREE-3-03 残留） | 已修复（67c4fd9b） |
| FREE-66-N01 | 中 | `scripts/main_v2.py:3896`（`tested_out = set()`）、`3922`（`ex.submit(test_batch_nodes, batch, chain_relay=relay_out, tested_out=tested_out)`）、`3938–3948`（`if ba... | [置信度: 高] `chain_retest` 共享 `tested_out` 集合被主线程无锁迭代、工作线程并发写入，触发 `RuntimeError: Set changed size during iteration` | 已修复（67c4fd9b） |
| FREE-68-N01 | 中 | `airport/subscribe/airport.py:653-688`（重点 `:688`）；端点初始化 `:289-292`；使用点 `:375`、`:412`、`:640`；对照重定向分支 `:516-517`。 | [置信度 高] `AirPort.get_subscribe` 更新 `api_prefix` 后未重建 `reg`/`send_email`/`fetch`，非标准前缀面板注册仍走旧端点 | 已修复（67c4fd9b） |
| FREE-68-N02 | 中 | `airport/subscribe/discovery.py:1006`（`_validate`）；`:848`（`DomainValidator` 调用 `get_register_require`）；`:966-970`（`_resolve` 已复制 `api_prefix`）；对照 `airport.py... | [置信度 高] `AirportCollector._validate` 覆盖原始 `api_prefix`，`DomainValidator` 未传入原始前缀，自定义前缀丢失 | 已修复（67c4fd9b） |
| FREE-68-N03 | 中 | `airport/subscribe/mailtm.py:79-103`（重点 `:80-85`）。 | [置信度 高] `monitor_account` 首次抓取失败/部分失败后重试成功，把已到达的验证码邮件计入基线导致漏信（FREE-58-N02 残留） | 已修复（67c4fd9b） |
| FREE-69-N01 | 中 | `airport/subscribe/pool_helpers.py:253-314`（`_clash_proxy_names_scan`，`item_key_indent` 在 L291-313）；调用点 `pool_helpers.py:327-331`（`_has_real_clash_proxy`）、`m... | `clash_proxy_names` 块扫描缩进跟踪在嵌套列表上失效：嵌套 `- name:` 误当代理名（公告绕过），嵌套列表先于 `name:` 时真实代理名漏读（合法 >64KB 订阅被剪） | 已修复（67c4fd9b） |
| FREE-69-N02 | 中 | `airport/subscribe/pool_helpers.py:193-211`（`_extract_flow_proxy_names`，回退正则 L207）；调用点 `pool_helpers.py:193-211`、`merge_shards.py:171-179`。 | `_extract_flow_proxy_names` 回退正则把嵌套 `name:` 当代理名，YAML 解析失败的 flow 公告订阅可绕过过滤 | 已修复（67c4fd9b） |
| FREE-69-N03 | 中 | `airport/subscribe/pool_helpers.py:214-233`（`_flow_depth`）、`pool_helpers.py:253-314`（flow_buffer 逻辑 L262-269、L277-283、L294-301）。 | `_clash_proxy_names_scan` 流式缓冲未处理 YAML 注释与未闭合 flow，合法/截断 flow 订阅返回空 names 被剪为 `empty_proxies` | 已修复（67c4fd9b） |
| FREE-69-N04 | 中 | `airport/subscribe/pool_helpers.py:193-205`（`_extract_flow_proxy_names` 的 `yaml.safe_load`）、`pool_helpers.py:253-314`（flow_buffer 可累积至 2MB/更大）、`pool_helpers.... | `_extract_flow_proxy_names` 对任意长度 flow 缓冲调用 `yaml.safe_load`，2MB flow 实测约 7s，16 并发健康检查/发现阶段 CPU 放大 | 已修复（67c4fd9b） |
| FREE-69-N05 | 中 | `airport/subscribe/workflow.py:179-192`（`_renew_signature` 未含 `account.ticket`）、`workflow.py:195-214`（`find_existing`）、`workflow.py:294-300`（`merge_config` 重... | 续期账号去重/合并仍丢失同邮箱的 ticket/password 差异（FREE-59-N06/N07 修复不完整） | 已修复（67c4fd9b） |
| FREE-69-N06 | 中 | `airport/subscribe/renewal.py:923-936`（reset flow）、`:938-955`（renew flow）、`:799-810`（`flow` 支付待支付订单后直接 `return True`）。 | `add_traffic_flow` 在 reset+renew 同时触发且存在待支付订单时，reset flow 支付待支付订单后 renew flow 再创建并支付新续期订单，造成重复续期/重复扣款 | 已修复（67c4fd9b） |
| FREE-69-N07 | 中 | `airport/subscribe/renewal.py:401-425`（`unclosed_ticket`，L418 `timestamp = _to_int(ticket.get("updated_at", -1), -1)`）、`renewal.py:505-513`（`submit_ticket`，L... | `submit_ticket` 对毫秒 `updated_at` 调用 `datetime.fromtimestamp` 未捕获异常，且缺失 `updated_at` 时跳过关闭旧工单 | 已修复（67c4fd9b） |
| FREE-70-N01 | 中 | `airport/subscribe/outbound/overlay.py:73-154`。 | [置信度 高] ZeroTier 校验格式/边界多处错位，并新增本地路径探测面 | 已修复（67c4fd9b） |
| FREE-70-N02 | 中 | `airport/subscribe/outbound/vpn.py:233-239`、`:373-442`。 | [置信度 高] OpenVPN 静态密钥/字段类型/边界校验缺口与过严 | 已修复（67c4fd9b） |
| FREE-70-N03 | 中 | `airport/subscribe/outbound/vpn.py:153-201`、`:463-499`。 | [置信度 高] Masque ECDSA DER 校验不完整，且缺少 `uri`/`name-cert-verify` 与 netmask 处理 | 已修复（67c4fd9b） |
| FREE-70-N04 | 中 | `airport/subscribe/outbound/shadowsocks.py:108-239`、`airport/subscribe/outbound/snell.py:120-164`。 | [置信度 高] Shadowsocks/Snell `shadow-tls` 缺少必填 `host`、`kcptun` 校验错字段、TLS 字段缺口 | 已修复（67c4fd9b） |
| FREE-70-N05 | 中 | `airport/subscribe/outbound/vmess.py:25-94`、`airport/subscribe/outbound/tls.py:203-215`。 | [置信度 高] VMess 安全模式与字段校验缺口，`cipher` 大小写过严 | 已修复（67c4fd9b） |
| FREE-70-N06 | 中 | `airport/subscribe/outbound/vless.py:78-123`、`trojan.py:30-73`、`anytls.py:14-25`、`tls.py:203-215`。 | [置信度 高] VLESS/Trojan/AnyTLS 字段与安全模式校验缺口/过严 | 已修复（67c4fd9b） |
| FREE-70-N07 | 中 | `airport/subscribe/outbound/quic.py:35-71`、`airport/subscribe/outbound/common.py:189-195`。 | [置信度 高] Tuic 字段缺失、版本校验缺失与两处过严 | 已修复（67c4fd9b） |
| FREE-70-N08 | 中 | `airport/subscribe/outbound/hysteria.py:106-130`、`airport/subscribe/outbound/common.py:90-104`、`:127-154`。 | [置信度 高] Hysteria2 字段缺失、`ports` 浮点未规范化 | 已修复（67c4fd9b） |
| FREE-70-N09 | 中 | `airport/subscribe/outbound/hysteria.py:39-92`。 | [置信度 高] Hysteria1 字段与协议校验缺口/过严 | 已修复（67c4fd9b） |
| FREE-70-N10 | 中 | `airport/subscribe/outbound/mieru.py:22-71`。 | [置信度 高] Mieru `traffic-pattern` 未做 protobuf 校验，`port-range` 过严 | 已修复（67c4fd9b） |
| FREE-70-N11 | 中 | `airport/subscribe/outbound/transport.py:180-220`、`:304-356`。 | [置信度 高] XHTTP `session-table` 房间容量未校验、`download-settings` 与传输层字段缺口 | 已修复（67c4fd9b） |
| FREE-70-N12 | 中 | `airport/subscribe/outbound/sudoku.py:106-113`、`:191-256`。 | [置信度 高] Sudoku `custom-table` 模式未校验、v2 `httpmask` 规则缺失/过严 | 已修复（67c4fd9b） |
| FREE-70-N13 | 中 | `airport/subscribe/outbound/vpn.py:51-81`、`:253-349`。 | [置信度 高] WireGuard/AmneziaWG 字段类型/边界与 `reserved`/`refresh` 缺口 | 已修复（67c4fd9b） |
| FREE-70-N14 | 中 | `airport/subscribe/outbound/overlay.py:19-58`。 | [置信度 高] EasyTier/Tailscale 校验仍大面积缺失或过严 | 已修复（67c4fd9b） |
| FREE-70-N15 | 中 | `airport/subscribe/outbound/ssh.py:18-81`。 | [置信度 高] SSH `private_key` 别名被丢弃、路径读取与密钥解析校验不足 | 已修复（67c4fd9b） |
| FREE-70-N16 | 中 | `shadowsocks.py:130-141`、`tunnel.py:43-50`，以及 `hysteria.py`、`vless.py`、`vmess.py`、`trojan.py`、`anytls.py`、`quic.py` 中均未校验 `ech-opts`。 | [置信度 高] `ech-opts` 校验普遍缺失或不完整（base64 与字段类型） | 已修复（67c4fd9b） |
| FREE-71-N01 | 中 | `airport/subscribe/crawl/helpers.py:478-493`（`check_status`）、`airport/subscribe/crawl/helpers.py:690-704`（`_read_subscription_body`）。 | `check_status` 与 `_read_subscription_body` 的慢滴流绕过 deadline | 已修复（67c4fd9b） |
| FREE-71-N02 | 中 | `airport/subscribe/crawl/helpers.py:862-867`（`_looks_like_subscription`）、`airport/subscribe/crawl/helpers.py:499`（`check_status`）、`airport/subscribe/crawl/he... | 纯文本 HTTP(S) 代理列表订阅回归误判过期，且单行错误页 URL 仍被放行 | 已修复（67c4fd9b） |
| FREE-71-N03 | 中 | `scripts/vpngate_source.py:54-107`（`_resolve_public_host`）、`scripts/vpngate_source.py:169`（`parse_ovpn_safe` 调用 `_is_public_server`）、`scripts/vpngate_source.... | VPN Gate 域名 DNS 校验无总预算、超时不缓存且泄漏线程 | 已修复（67c4fd9b） |
| FREE-71-N04 | 中 | `scripts/vpngate_source.py:110-138`（`_is_public_server` 仅解析时校验）、`scripts/vpngate_source.py:169`、`scripts/vpngate_source.py:474-502`（`make_vpngate_uri` 第 487 ... | 域名 `remote` 的 DNS rebinding 残留 | 已修复（67c4fd9b） |
| FREE-71-N05 | 中 | `airport/subscribe/crawl/helpers.py:123-132`。 | `crawl/helpers.read_response_limited` 无 deadline/read1，慢滴流可长期阻塞调用方 | 已修复（67c4fd9b） |
| FREE-72-N01 | 中 | `collector/Discover/TelegramCollector.cs:264-276`（`SyncSeeds` legacy cursor 复活）、`collector/Discover/TelegramCollector.cs:342-350`（`PrunePools` 移除 candidate/d... | [置信度 高] `PrunePools` 移除的 TG 频道被残留 `TgCursors` 复活为 active builtin，且旧缓存常驻（新发现） | 已修复（67c4fd9b） |
| FREE-72-N02 | 中 | `collector/Discover/TelegramCollector.cs:520-548`（hash 分支 L531-539，非 hash 分支 L541-547）。 | [置信度 高] `IsContinuationLine` 续行判定过宽，完整 URI 后的单 token 行被拼进 query/fragment（FREE-62-N03 修复回归） | 已修复（67c4fd9b） |
| FREE-72-N03 | 中 | `collector/core/NodeParser.cs:49-51`（`MarkdownSuffixRegex`）、`collector/core/NodeParser.cs:55-76`（`TrimNodeUri`，关键 L61、L73-74）、`collector/core/NodeParser.cs:1... | [置信度 高] `TrimNodeUri` 对含 query/fragment 的 URI 不再裁剪尾随 `)`/`,`/`;`/`.`，括号/正文 URI 被污染（FREE-62-N04 修复回归） | 已修复（67c4fd9b） |
| FREE-72-N04 | 中 | `collector/Discover/Program.cs:842-930`（`ProcessUrlAsync`；304 分支 L883-889，缓存分支 L850-862，200 分支 L890-903）、`collector/Discover/Program.cs:914-915`（`nextSourceC... | [置信度 高] Meta 聚合索引展开的订阅 URL 未持久化，父源 304 时其节点从产物与 `source_cache` 消失（新发现） | 已修复（67c4fd9b） |
| FREE-65-N05 | 低 | `scripts/main_v2.py:868-877`（`_proxy_peer_allowed`）、`scripts/main_v2.py:894`（`_assert_public_peer` 放行条件）。 | 非回环 HTTP/SOCKS 代理默认被拦截且无文档/错误提示（FREE-55-N07 设计变更） | 已修复（67c4fd9b） |
| FREE-65-N06 | 低 | `scripts/main_v2.py:1441-1445`（`_apply_ws_early_data`）、`scripts/main_v2.py:4287-4289`（`outbound_to_clash` ws-opts 写入）。 | `_apply_ws_early_data` 不限制 `ed` 上限，超大整数写入 `max_early_data`/`max-early-data`（mihomo 字段校验） | 已修复（67c4fd9b） |
| FREE-65-N07 | 低 | `scripts/main_v2.py:1413`（reality `utls.fingerprint`）、`scripts/main_v2.py:1504-1506`（vless `flow`）、`scripts/main_v2.py:1751-1753`（hy2 `obfs`）、`scripts/main_v... | `_parse_tls_params` reality 空 `fp=` 生成空 `client-fingerprint`；解析器枚举字段未校验（mihomo 字段校验） | 已修复（67c4fd9b） |
| FREE-65-N08 | 低 | `scripts/main_v2.py:1292-1316`（`_verify_concord_exe` 循环与选择逻辑）。 | `_verify_concord_exe` 仍以子串 "concord" 判定权威行：警告行可误通过，无版本 concord 行可误失败（FREE-55-N04 残留/回归） | 已修复（67c4fd9b） |
| FREE-65-N09 | 低 | `scripts/main_v2.py:2613`（`_URL_VALIDATE_DNS_SEM = Semaphore(32)`）、`scripts/main_v2.py:2642-2659`（`_getaddrinfo_timeout` 0.1s 获取信号量、线程启动/释放）、`scripts/main_v2... | `_is_safe_public_url` 的 32 槽 `_URL_VALIDATE_DNS_SEM` 仍可被挂起 DNS 耗尽导致全量 fail-closed（FREE-55-N03 残留） | 已修复（67c4fd9b） |
| FREE-65-N10 | 低 | `scripts/main_v2.py:2896-2917`（`_knock` 解包与 `raw in RES_HINT_RAWS`）、`scripts/main_v2.py:2925`（`ex.map(_knock, chunk)` 无逐项隔离）。 | `prefilter_candidates._knock` 对畸形候选仍中止整轮预检（FREE-55-N06 残留） | 已修复（67c4fd9b） |
| FREE-65-N11 | 低 | `scripts/main_v2.py:1342-1347`（`setup_environment` 下载 GeoLite2）、`scripts/main_v2.py:1107-1112`（`download_file` 新鲜文件早退）。 | `setup_environment` 未校验 GeoLite2 Country/ASN mmdb，损坏文件在 24h TTL 内被接受且不重下（FREE-3-14 残留） | 已修复（67c4fd9b） |
| FREE-65-N12 | 低 | `scripts/main_v2.py:1101-1195`（`download_file`，`timeout=300` 仅单次 socket 超时，`iter_content` 循环无总截止时间）。 | `download_file` 无总 deadline，慢滴流可长期占用下载线程 | 已修复（67c4fd9b） |
| FREE-65-N13 | 低 | `scripts/main_v2.py:2976-2987`（`_release_reserved_ports`）。 | `_release_reserved_ports` 对重复端口列表抛 `KeyError` | 已修复（67c4fd9b） |
| FREE-65-N14 | 低 | `scripts/main_v2.py:932-943`（`_is_collector_state_url`）。 | `_is_collector_state_url` 未拒绝 userinfo/非默认端口（FREE-55 观察残留） | 已修复（67c4fd9b） |
| FREE-66-N02 | 低 | `scripts/main_v2.py:3938–3948`（任一 `batch_ok=True` 的批次迭代整个 `tested_out` 加入 `tested_keys`）、`3958–3961`（`failed_keys` 标 `_chain_failed`）。 | [置信度: 高] 共享 `tested_out` 导致批次异常时其候选仍被其他成功批次提交进 `tested_keys` 并标 `_chain_failed`（FREE-56-N03 残留） | 已修复（67c4fd9b） |
| FREE-66-N03 | 低 | `scripts/main_v2.py:3458–3459`（`"exit_asn_org_online": (exit_asn_org or "")[:120]`、`"exit_isp_online": (exit_isp or "")[:120]`）；来源 `3335–3336`（`j.get("asn_or... | [置信度: 高] `_probe_via_socks` 返回构造对 `exit_asn_org_online`/`exit_isp_online` 直接切片，非字符串抛 `TypeError`，且函数无外层异常隔离 | 已修复（67c4fd9b） |
| FREE-66-N04 | 低 | `scripts/main_v2.py:4002–4003`（`_load_ip_cache` 仅判断 `now - v.get("ts", 0) < IP_INTEL_CACHE_TTL`）、`4058–4065`（`get_rdns` 的 `float(ent.get("ts", 0) or 0)` 仅捕获 ... | [置信度: 高] IP 情报缓存 `ts: Infinity` 永不过期、`scamalytics` 对 `val: 1e400` 抛未捕获 `OverflowError`（FREE-4-18 残留） | 已修复（67c4fd9b） |
| FREE-66-N05 | 低 | `scripts/main_v2.py:4166`（`idc_text = (ip_api_rec.get("asname") or ip_api_rec.get("org") or org or "").lower()`）；`ip_api_rec` 分支 `4146–4167`。 | [置信度: 高] `classify_network_type` 的 `ip_api_rec` 分支对非字符串 `asname`/`org` 抛 `AttributeError`（FREE-56-N01 同类残留） | 已修复（67c4fd9b） |
| FREE-66-N06 | 低 | `scripts/main_v2.py:5423`（`if not n.get("outbound") or n.get("ippure_checked") or id(n) in seen_ids: continue`）；`_fetch_one` L5500 才检查 `ippure_attempted` 并直接... | [置信度: 高] `probe_nodes_ippure` 分组未跳过 `ippure_attempted` 节点，已尝试失败节点仍占端口/启动 mihomo | 已修复（67c4fd9b） |
| FREE-66-N07 | 低 | `scripts/main_v2.py:4243–4258`（`server` 原样、`server_port` 原样、`server_ports[0]` 仅 `int()` 无范围校验）、`4401–4402`（`",".join(p.replace(":", "-") for p in node["serve... | [置信度: 高] `outbound_to_clash`/`outbound_to_v2ray_link` 未校验 `server`/`server_port`/`server_ports`/`headers`/`host` 类型，畸形 outbound 生成非法配置或抛异常（FREE-36-N04 残留） | 已修复（67c4fd9b） |
| FREE-66-N08 | 低 | `scripts/main_v2.py:1537–1559`（`_normalize_node_fields` 只归一 `raw/server/proto/port/exit_ip/org/exit_asn_org_online/net_type/confidence/speed_bps/speed_mbps/l... | [置信度: 高] `_normalize_node_fields` 未归一 `exit_asn_online`/`exit_isp_online`/`exit_country_online`，非 int/str 的 ASN 会降级分类并原样进入输出（FREE-56-N01 残留） | 已修复（67c4fd9b） |
| FREE-66-N09 | 低 | `scripts/main_v2.py:4897–4919`（`ob` 为 `None` 时 `n["outbound"] = None` 后仍 `filtered_nodes.append(n)`）、`4922–4937`（继续参与延迟/速度过滤并进入 `unique_nodes`/`residential`/... | [置信度: 高] `classify_and_export` 保留 `outbound=None` 的节点并计入 `unique_nodes`，但 `export_all` 会跳过，统计/反雪崩计数与导出不一致 | 已修复（67c4fd9b） |
| FREE-67-N01 | 低 | `scripts/main_v2.py:8101-8111`（`_meta_int`，`if v is None: return default` 在 L8103–8104）、`:8116`（`expected_shards = _meta_int("shard_count", min_value=1, max_... | `_meta_int` 对显式 `null` 返回默认值，`shard_count: null` 绕过缺片/损坏分片门禁（FREE-57-N06 残留） | 已修复（67c4fd9b） |
| FREE-67-N02 | 低 | `scripts/main_v2.py:7049-7051`（`names` 集合仅收 `isinstance(..., str)` 的 `name`）、`:7052-7062`（group 引用校验）、`:7063-7069`（`dialer-proxy` 校验）。 | `verify_output_artifacts` 对非字符串 proxy/group `name` 静默排除，含非法 `name` 的 YAML 可通过门禁（FREE-57-N02 残留） | 已修复（67c4fd9b） |
| FREE-67-N03 | 低 | `scripts/main_v2.py:7683`（`MAX_JSON_GZ_BYTES = 256 * 1024 * 1024`）、`:7686-7696`（`_read_json_gz`）；对照 `:922`（`MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024`）。 | `_read_json_gz` 256 MiB 解压上限仍有约 5 倍 Python 对象内存放大，且为网络解压上限的 4 倍（FREE-57-N01 残留） | 已修复（67c4fd9b） |
| FREE-67-N04 | 低 | `scripts/main_v2.py:7372-7376`（`_write_main_terminal`）、`:7445`、`:7509`、`:7517`、`:7524`、`:7533`、`:7539`、`:7583`、`:7585`（调用点均未检查返回值）；对照 `:7379-7386`（`main` 仅在异... | `_write_main_terminal` 返回值被所有调用点忽略，两次写入都失败时 main 以退出码 0 结束且状态停留在 `running`（FREE-57-N05 残留） | 已修复（67c4fd9b） |
| FREE-67-N05 | 低 | `scripts/main_v2.py:8199-8214`（merge 汇总循环，`:8214` 直接 `test_results.append(r)`）；关联 `:4695-4698`（`classify_and_export` 不检查 `alive`）。 | `run_stage_merge` 读取分片结果不校验 `alive`，`alive: false` 的损坏/篡改 artifact 节点仍会进入分类并导出 | 已修复（67c4fd9b） |
| FREE-67-N06 | 低 | `scripts/main_v2.py:7451-7454`（`_main_impl`）、`:7641-7644`（`_prepare_candidates_pipeline`）；关联 `:7201-7211`（`load_residential_state` 不校验 key 格式）。 | `residential_state.json` 的 key 端口段直接 `int()`，超 4300 位数字/上标数字导致 `_main_impl` 与 `_prepare_candidates_pipeline` 崩溃 | 已修复（67c4fd9b） |
| FREE-67-N07 | 低 | `scripts/main_v2.py:8372-8379`（`__main__` 的 `--verify-output` 分支）。 | `--verify-output=DIR` 的值被忽略，始终校验默认 `OUTPUT_DIR` | 已修复（67c4fd9b） |
| FREE-67-N08 | 低 | `scripts/main_v2.py:6915-6916`、`:6924-6925`（`isinstance(data.get("unique_exported"), int)`）；关联 `:6975-6994`（`check_shrink_guard`）。 | `load_previous_export_count` 接受 `bool` 与负数，`unique_exported: true/-5` 会关闭缩水守卫（FREE-57 观察项扩展） | 已修复（67c4fd9b） |
| FREE-67-N09 | 低 | `scripts/main_v2.py:5422-5424`（`probe_nodes_ippure` 循环 `n.get("outbound")`）、`:5618`（`probe_residential_ai_unlock` 列表推导 `n.get("outbound")`）、`:7222-7226`（`upd... | `probe_nodes_ippure`、`probe_residential_ai_unlock`、`update_residential_state`、`_compute_source_yield` 缺少非 dict 节点守卫 | 已修复（67c4fd9b） |
| FREE-67-N10 | 低 | `scripts/main_v2.py:8130-8143`（`raw_source_counts` 校验只要求 `int/float` 且有限非负）、`:8279`（`sy_map` 直接使用 `cnt`）、`:8293-8297`（`tg_fresh_stats` 用 `_safe_int_field` 截断）。 | `meta.raw_source_counts` 接受非整数 float，`source_yield.raw` 与 `tg_fresh_stats.raw` 口径不一致（FREE-57-N06 残留） | 已修复（67c4fd9b） |
| FREE-68-N04 | 低 | `airport/subscribe/airport.py:198-202`（`NoRedirHandler`）、`:205-225`（`issspanel`）。 | [置信度 高] `airport.NoRedirHandler` 只别名 301，303/307/308 仍跟随且 `issspanel` 绕过 `safe_urlopen`（FREE-58-N09 同类残留） | 已修复（67c4fd9b） |
| FREE-68-N05 | 低 | `airport/subscribe/airport.py:229-232`（`_is_json_object`）、`:329-359`（回退与解析）。 | [置信度 高] `get_register_require` 把 JSON 错误对象当合法配置，跳过 `ANOTHER_API_PREFIX` 回退（FREE-58-N13 残留） | 已修复（67c4fd9b） |
| FREE-68-N06 | 低 | `airport/subscribe/discovery.py:337-346`（重点 `:342-345`）；对照 `airport.py:822-830` 的明文回退。 | [置信度 高] `probe_direct_sub_url` 对误标 `Content-Encoding: gzip` 的明文订阅无回退，直接拒绝（FREE-48-N01 同类残留） | 已修复（67c4fd9b） |
| FREE-68-N07 | 低 | `airport/subscribe/mailtm.py:79-103`（重点 `:88-98`）。 | [置信度 高] `monitor_account` 轮询循环先请求再检查 deadline，timeout=0 仍请求 2 次，超时可被一次完整抓取拉长 | 已修复（67c4fd9b） |
| FREE-68-N08 | 低 | `airport/subscribe/collect.py:332-689`（`cleanup_workspace` `:350-352`；提前退出 `:381-395`、`:397-399`、`:414-416`、`:526-529`、`:615-620`；正常清理 `:689`）。 | [置信度 中] `collect.aggregate` 仍无 try/finally，异常路径跳过 `cleanup_workspace` | 已修复（67c4fd9b） |
| FREE-68-N09 | 低 | `collect.py:72-84`（`_read_text_file` 整文件读入）；`airport.py:379`（`sen_email_verify`）、`:423`（`register`）、`:644`（`fetch_unused`）；`mailtm.py:160`（`RootSh.get_domain... | [置信度 高] 多处无界读取：本地文件整读与 provider `response.read()` 无上限 | 已修复（67c4fd9b） |
| FREE-68-N10 | 低 | `mailtm.py:143-217`（`RootSh.get_account`，重点 `:198`、`:210`）、`:219-283`（`get_messages`，重点 `:244`）、`:284-300`（`delete_account`，重点 `:295`）；对照 `get_domains_list` ... | [置信度 中] `RootSh` 请求 gzip 但不解压，第三轮后 200 gzip 响应直接返回 None 且不重试 | 已修复（67c4fd9b） |
| FREE-68-N11 | 低 | `airport/subscribe/discovery.py:767-771`（重点 `:770`）。 | [置信度 中] `_fetch_path` 的 `"unsafe" in text.lower()` 会把无关 SSL 错误判为 SSRF 不重试 | 已修复（67c4fd9b） |
| FREE-68-N12 | 低 | `airport/subscribe/discovery.py:572-577`。 | [置信度 高] `TelegramSource._page_urls` 在 cursor=21 等边界生成 `?before=1` 空页 | 已修复（67c4fd9b） |
| FREE-69-N08 | 低 | `airport/subscribe/pool_helpers.py:36-68`（L44-49 `decompress` 异常返回、L53-58 `flush` 异常返回）。 | `_decompress_zlib_limited` 在 zlib.error 且已有部分输出时返回部分内容并标记 ok，损坏的多成员 gzip 后续成员被静默丢弃 | 已修复（67c4fd9b） |
| FREE-69-N09 | 低 | `airport/subscribe/merge_shards.py:295`（`if not text or len(text.strip()) < 20: return False, "empty_body"`）、`airport/subscribe/pool_helpers.py:384`（`if len(... | `check_sub_health` / `is_subscription_body` 的 `<20` 字符阈值拒绝合法短订阅，与 `_check_subscription_nodes` 判定不一致 | 已修复（67c4fd9b） |
| FREE-69-N10 | 低 | `airport/subscribe/pool_helpers.py:21`（`_NODE_SCHEME_RE`）、`airport/subscribe/merge_shards.py:161-164`（`_PROXY_SCHEMES`）、`merge_shards.py:204-219`（行过滤与 `is_re... | `_NODE_SCHEME_RE`/`_PROXY_SCHEMES` 缺少 `hysteria://`（v1），混合 hysteria v1 真实节点 + 公告 vless 被误判 `notice_only_stub`；仅 hysteria v1 订阅被 discovery 拒绝而 merge 接受 | 已修复（67c4fd9b） |
| FREE-69-N11 | 低 | `airport/subscribe/workflow.py:242-252`（`judge_exists` renew 分支不比较 nodes）、`workflow.py:309-312`（仅在双方都无 uris/proxies 时合并 subscribe）。 | `merge_config` 续期站点仅按域名/邮箱交集判重，合并时不同 nodes 会丢失一侧节点（顺序相关） | 已修复（67c4fd9b） |
| FREE-69-N12 | 低 | `airport/subscribe/pool_helpers.py:367-371`（`is_real_uri_line` 行首 `_NODE_SCHEME_RE.match`）、`pool_helpers.py:381-404`（`is_subscription_body`，`_CLASH_PROXIES_R... | `is_subscription_body`/`is_real_uri_line` 对 UTF-8 BOM 单行 URI 或 BOM Clash YAML 判定 False，与 merge 阶段不一致 | 已修复（67c4fd9b） |
| FREE-70-N17 | 低 | `airport/subscribe/outbound/common.py:350-365`、`hysteria.py:111`、`quic.py:106`。 | [置信度 高] Hysteria2/ShadowQuic 宽松流量格式导致带宽静默为 0 | 已修复（67c4fd9b） |
| FREE-70-N18 | 低 | `airport/subscribe/outbound/tunnel.py:21-51`。 | [置信度 高] TrustTunnel 缺少 TLS 字符串字段校验 | 已修复（67c4fd9b） |
| FREE-70-N19 | 低 | `airport/subscribe/outbound/tls.py:146-186`、`:203-215`。 | [置信度 高] 空 `shadow-tls-opts`/`restls-opts` 被过严拒绝 | 已修复（67c4fd9b） |
| FREE-71-N06 | 低 | `airport/subscribe/crawl/helpers.py:677`、`717-720`、`801-816`、`502-513`；`airport/requirements.txt`；`airport/subscribe/utils.py:374-395`。 | brotli 支持不完整：依赖未声明、大响应截断、复合编码与 HTTPError 分支遗漏 | 已修复（67c4fd9b） |
| FREE-71-N07 | 低 | `scripts/vpngate_source.py:300-333`（`_read_response_text_limited`、`_read_response_json_limited`）、`scripts/vpngate_source.py:336-400`（`fetch_vpngate_rows`）。 | `fetch_vpngate_rows` 响应读取阶段未检查 deadline，回退 `r.json()` 无上限 | 已修复（67c4fd9b） |
| FREE-71-N08 | 低 | `airport/subscribe/crawl/extract.py:96-99`、`120-129`、`131-148`。 | `extract_subscribes` 的 include/token 边界：全角标点不剥离、`/,;` 截断路径与查询 URL | 已修复（67c4fd9b） |
| FREE-71-N09 | 低 | `airport/subscribe/crawl/extract.py:56-65`、`117-121`、`172-178`。 | `_extract_query_urls` 遇畸形 IPv6 URL 抛 `ValueError`，中止后续订阅提取 | 已修复（67c4fd9b） |
| FREE-71-N10 | 低 | `airport/subscribe/crawl/helpers.py:299-303`（`load_records`）、`scripts/vpngate_source.py:409-410`、`433-434`（`load_vpngate_state`、`update_vpngate_state`）。 | 本地 JSON 记录/状态文件 UTF-8 BOM 未处理，静默丢数据或重置状态 | 已修复（67c4fd9b） |
| FREE-71-N11 | 低 | `scripts/test_parsers.py:1806-1823`、`1307-1316`、`1886-1891`、阶段 20 结束处 `1893`。 | `scripts/test_parsers.py` 阶段 20 模块级状态未清理，测试间残留 | 已修复（67c4fd9b） |
| FREE-72-N05 | 低 | `collector/core/GitHubService.cs:321-365`（L327-336 选择 `fetchUrl`，L359-364 catch 返回空结果）；对照 `GetUrlAsync` L249-266 已补回退。 | [置信度 高] `GetUrlConditionalAsync` 受限模式镜像失败不回退直连（FREE-62-N08 修复不完整） | 已修复（67c4fd9b） |
| FREE-72-N06 | 低 | `collector/Discover/TelegramCollector.cs:650-670`（step 2 `SplitNodeLines(plain)` 与 step 3 `B64CandidateRegex`）。 | [置信度 高] `ExtractMessageNodes` 纯 Base64 正文被 step 2 与 step 3 重复解码，raw/dupRatio/DensityScore 统计翻倍（新发现） | 已修复（67c4fd9b） |
| FREE-72-N07 | 低 | `collector/Discover/TelegramCollector.cs:624-627`。 | [置信度 高] `ExtractMessageNodes` 在存在 `tgme_widget_message_text` 但块解析为空时直接返回空，未闭合/畸形正文丢失（FREE-62-N02 修复回归） | 已修复（67c4fd9b） |
| FREE-72-N08 | 低 | `collector/core/NodeParser.cs:807-846`（关键 L844）。 | [置信度 高] `GetDedupKey` 对缺端口 IPv6 URI 仍返回非空键（FREE-62-N05 残留） | 已修复（67c4fd9b） |
| FREE-72-N09 | 低 | `collector/Discover/Program.cs:407-414`（`TgStatusRank` 默认 0）、`collector/Discover/Program.cs:416-454`（`NormalizeTgChannels`）。 | [置信度 高] `NormalizeTgChannels` 未知/空状态未归一化，chosen 为空状态 + other dead 时保持空状态（FREE-62-N07 残留） | 已修复（67c4fd9b） |
| FREE-72-N10 | 低 | `collector/Discover/TelegramCollector.cs:1035-1041`（`http` 客户端）、`collector/Discover/TelegramCollector.cs:1100`（`ReadAsStringAsync`）。 | [置信度 高] `TelegramCollector` 频道页 `HttpClient` 未设置响应体大小上限（新发现） | 已修复（67c4fd9b） |
| FREE-72-N11 | 低 | `collector/Discover/Program.cs:216`（发现预算 30 分钟）、`collector/Discover/Program.cs:250`（导出预算 22 分钟）；`.github/workflows/update.yml:20`（`timeout-minutes: 30`）。 | [置信度 高] collector 内部预算 30m+22m 超过 workflow discover job `timeout-minutes: 30`（新发现，跨文件） | 已修复（67c4fd9b） |
| FREE-72-N12 | 低 | `collector/Discover/TelegramCollector.cs:446-463`（关键 L453-456）。 | [置信度 中] `IsReplyPreviewBlock` 在回复预览锚点内含嵌套 `<a>` 时识别失败（FREE-62-N02 边界） | 已修复（67c4fd9b） |
| FREE-73-N01 | 低 | `web/src/components/SourcesView.tsx:70`（`(s.url // '').toLowerCase().includes(q) // (s.error // '').toLowerCase().includes(q)`）、`:325`（`{s.error // \`HTTP ${... | [置信度：高] `SourcesView` 对 `s.url`/`s.error` 直接调用 `.toLowerCase()` 并渲染，非字符串字段会崩溃（FREE-11-20 残留） | 已修复（67c4fd9b） |
| FREE-73-N02 | 低 | `web/functions/api/pool.js:36`（`keyProtected: isSubscribes && !unlocked`）；`web/functions/api/summary.js:82`（`keyProtected: Boolean((env?.SUB_KEY // '').trim(... | [置信度：高] `pool.js` 与 `summary.js` 的 `keyProtected` 字段语义相反（FREE-63-N06 修复残留） | 已修复（67c4fd9b） |
| FREE-73-N03 | 低 | `web/functions/api/pool.js:3`、`web/functions/api/summary.js:15`、`web/functions/api/preview.js:5` 仅导出 `onRequestGet`；`web/functions/sub/[[path]].js:9-19` 有 `o... | [置信度：中] `/api/*` 响应带 ACAO 但无 OPTIONS 预检处理，跨域浏览器用 `X-Sub-Key` 头会失败（FREE-63-N02 修复残留） | 已修复（67c4fd9b） |
| FREE-73-N04 | 低 | `web/src/lib/constants.ts:72`（`const k = (subKey !== undefined ? subKey : getStoredSubKey()).trim()`）；`web/src/App.tsx:32,206`；调用方 `web/src/components/Overvi... | [置信度：中] `buildSubUrl` 网关链接从 sessionStorage 取 key，存储被禁用时与 App 状态分叉 | 已修复（67c4fd9b） |
| FREE-73-N05 | 低 | `web/functions/api/summary.js:47-48`（`Number(health.failed_sources) // 0`、`Number(health.total_sources) // 0`）、`:67-68`（`Number(health.total_raw_unique) // 0... | [置信度：高] `summary.js` 对 health 顶层计数字段归一化/校验不完整：非有限值序列化成 `null`，字段缺失时降级阈值失效（FREE-63-N07 / FREE-11-11 残留） | 已修复（67c4fd9b） |
| FREE-74-N01 | 低 | `.github/workflows/update.yml:37-83`（`Restore Collector State Cache`）、`:177-230`（`Persist Collector State & Pools to Release`） | `update.yml` discover 的 collector-state Release 读写无重试/退避，瞬时 API 错误直接失败 | 已修复（67c4fd9b） |
| FREE-74-N02 | 低 | `.github/workflows/sync-myclash.yml:102-136`（尤其 `:105`、`:113-118`） | `sync-myclash.yml` `normalize_udp_reject` 在 MATCH 前已有精确 UDP 规则、MATCH 后另有重复/宽松格式规则时不告警不归一化 | 已修复（67c4fd9b） |
| FREE-74-N03 | 低 | `.github/workflows/sync-myclash.yml:138-156` | `sync-myclash.yml` `normalize_private_ip_duplicate` 不识别带额外选项（如 `src`）的 private_ip 规则 | 已修复（67c4fd9b） |
| FREE-74-N04 | 低 | `.github/workflows/sync-myclash.yml:160-166` | `sync-myclash.yml` 上游模板下载无大小上限 | 已修复（67c4fd9b） |
| FREE-74-N05 | 低 | `.github/workflows/airport.yml:337-375`（尤其 `:365-372`） | `airport.yml` merge 的 `Publish airport-pool` 对 `gh release upload/edit/create` 无重试 | 已修复（67c4fd9b） |
| FREE-74-N06 | 低 | `airport/requirements.txt:1-2` | `airport/requirements.txt` 依赖未固定版本 | 已修复（67c4fd9b） |
