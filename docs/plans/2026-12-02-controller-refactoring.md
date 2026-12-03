# Controller 彻底重构实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 一次彻底重构：修复全项目审计发现的真实 bug（安全/正确性），Celery 任务层 id 化与重试语义修复，按既有设计实施 usage outbox，最后做结构收敛与整洁性收尾。

**Architecture:** 5 个阶段，每阶段独立可交付、可合并。Phase 1 修真实 bug（各自独立提交）；Phase 2 任务层 id 化是 Phase 3 outbox 的前置（trigger-only 任务依赖）；Phase 3 按 `docs/specs/2026-11-18-controller-usage-outbox-design.md` 实施；Phase 4 在前三阶段稳定后移动分层；Phase 5 整洁性收尾。

**Tech Stack:** Django 5.2 / DRF 3.18 / Celery + Valkey / PostgreSQL / Kubernetes / Helm。

**Spec:** Phase 3 的权威 spec 是 `docs/specs/2026-11-18-controller-usage-outbox-design.md`（执行者必须同读）。Phase 1/2/4/5 的依据是 2026-12-02 的全项目审计发现（各任务内联引用文件:行号）。

## Global Constraints

- AGENTS.md 是约定单一事实源：fat model（NO Service Classes）、flake8 99 cols / 复杂度 max 12、`api/migrations` 不 lint。
- 测试：`DryccTestCase` + `@requests_mock.Mocker(real_http=True, adapter=adapter)`；`task_always_eager=True`（testing.py:19）。
- 每个任务独立提交，conventional commit 风格（`fix(...)`/`refactor(...)`/`feat(...)`）。
- 不改变 CLI/SDK 的 HTTP 契约（URL、payload、响应字段）。
- 迁移号：outbox 用 **0036**（spec 写的 0035 已被 `0035_app_archived.py` 占用）。
- 测试命令统一前缀：`cd rootfs && ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput <modules>`。
- 每个任务提交前跑 `cd rootfs && ../.venv/bin/flake8 <改动文件>`。
- **调度规范**：所有 Celery 任务调度统一 `transaction.on_commit(lambda: task.delay(...))`——autocommit 下立即执行（零行为变化），事务内延迟到提交后（正确性保险）。TestCase 里用 `captureOnCommitCallbacks` 显式执行回调。
- 已核实的事实（不要重新质疑）：无 `ATOMIC_REQUESTS`；`Build`/`Release` 模型无事务；所有传模型实例的任务调用点均不在事务内，id 重载安全。

## Review Focus

以 spec 未明说但最可能咬人的输入/失败模式为准：

1. **并发 Scheduler 客户端**：两个不同 App 的客户端交替使用资源时 metadata 必须隔离（Task 1 的测试锚点）。
2. **入队后对象被删除**：id 化任务的 worker 重载遇 `DoesNotExist` 必须按终态处理，不盲目重试（Phase 2 每任务测试）。
3. **JSON 切换时 broker 里的旧 pickle 消息**：部署切换瞬间残留消息不能导致 worker 反序列化执行或崩溃（Task 12 的迁移步骤）。
4. **长 pipeline 超硬时限**：watch 3600s > 全局 task_time_limit 1800s 的场景（Task 17）。
5. **outbox 重复投递**：同一 identifier 重入队不得重置退避或产生第二次逻辑投递（Task 23 的测试锚点）。
6. **事务回滚后的幽灵用量**：post_save 入队的用量在回滚后不得发送（Phase 3 全程约束）。

---

## Phase 1 — 安全与正确性修复

### Task 1: Scheduler 客户端实例隔离（CRITICAL）

**Files:** `scheduler/__init__.py:44,52-91`；`scheduler/mock.py:1115-1130`；测试 `scheduler/tests/test_client.py`（无则新建）。

**问题：** `resource_mapping` 是类属性，每次 `__init__` 重建类级映射并绑定最新客户端——已复现 `first.deployment.client is second`，跨 App metadata 串用。

- [ ] **Step 1:** 写失败测试：创建两个带不同 metadata 的 `KubeHTTPClient`，交替访问 `deployment` 等资源，断言每个资源实例的 `.client` 与 `.metadata` 属于各自客户端。
- [ ] **Step 2:** 跑测试确认 FAIL（`first.deployment.client is second`）。
- [ ] **Step 3:** `KubeHTTPClient.__init__` 中改 `self.resource_mapping = OrderedDict()`（实例级），禁止写类属性；资源实例只绑定所属客户端；`MockSchedulerClient` 复用同一实例级初始化。
- [ ] **Step 4:** 跑测试确认 PASS；回归 `scheduler.tests`。
- [ ] **Step 5:** `git commit -m "fix(scheduler): isolate resource instances per client"`。

### Task 2: WorkspaceMember 详情过滤绕过（已验证）

**Files:** `rootfs/api/views/workspace.py:78-84`；`rootfs/api/tests/test_workspace.py`。

**问题：** `get_object()` 绕开带成员过滤的 `get_queryset()`，任意已认证用户可读他 workspace 成员的角色/邮箱。

- [ ] **Step 1:** 写失败测试：非成员用户 retrieve `/workspaces/{id}/members/{user}/` 应 404（当前返回 200 泄露）。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** `get_object()` 改为 `get_object_or_404(self.get_queryset(), user__username=self.kwargs['user'])` 并 `self.check_object_permissions(self.request, obj)`。
- [ ] **Step 4:** 确认 PASS；成员正常访问的既有测试不回归。
- [ ] **Step 5:** `git commit -m "fix(workspace): enforce membership filtering on member detail"`。

### Task 3: App 转移目标 Workspace 权限（已验证）

**Files:** `rootfs/api/views/app.py:137-146`；`rootfs/api/models/app.py`；`rootfs/api/tests/test_app.py`。

**问题：** 只查源 workspace admin，目标用全局管理器解析——可转移到任意 workspace。

- [ ] **Step 1:** 写失败测试：操作者非目标 workspace 成员/普通 member/viewer 时转移应 403/404；双方 admin 成功。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 新增 `App.transfer_to(workspace)`（归属变更+配额检查+provisioning 编排下沉模型）；视图要求源与目标 workspace 均为 admin，目标从授权 queryset 解析（非成员 404）。
- [ ] **Step 4:** 确认 PASS；`DRYCC_WORKSPACE_MAX_APPS` 在转移场景的既有测试不回归。
- [ ] **Step 5:** `git commit -m "fix(apps): require admin on both workspaces for transfer"`。

### Task 4: LimitPlan 详情绕过 disabled 过滤

**Files:** `rootfs/api/views/limit.py:33-47`；`rootfs/api/tests/test_limit.py`。

- [ ] **Step 1:** 失败测试：disabled plan 详情应 404。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 详情改 `get_object_or_404(self.get_queryset(), ...)` 并保留对象权限检查。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(limits): hide disabled plans from detail endpoint"`。

### Task 5: Volume expand 校验 + 下沉模型

**Files:** `rootfs/api/views/volume.py:26-36`；`rootfs/api/models/volume.py`；`rootfs/api/serializers/__init__.py:726-737`（validate_size 复用）；`rootfs/api/tests/test_volume.py`。

- [ ] **Step 1:** 失败测试：超上限/非法格式/缺 size/非 CSI/缩容各返回 400（当前部分 500 或绕过校验）。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 新增 `Volume.expand(size)`：CSI 类型限制、缩容拒绝、持久化编排下沉；视图用 serializer 的 size validator 校验后调用模型方法。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(volumes): validate size on expand and move logic to model"`。

### Task 6: Build loopback 镜像约束双入口一致

**Files:** `rootfs/api/views/app.py:158-165`；`rootfs/api/views/hooks.py:105-107`；`rootfs/api/models/build.py`；`rootfs/api/tests/test_build.py`、`test_hooks.py`。

**问题：** REST 先 save 再检查 loopback（失败留脏记录）；BuildHook 完全无检查。

- [ ] **Step 1:** 失败测试：非法镜像 REST 请求后 DB 无 Build；Hook 同约束不创建 Release。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** loopback 校验移到 Build 模型的保存/发布前置（两个真实入口共享），任何 DB 写入前执行。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(builds): enforce loopback image constraint before persistence"`。

### Task 7: Gateway/Route upsert 正确性

**Files:** `rootfs/api/views/gateway.py:23-62`；`rootfs/api/tests/test_gateway.py`。

- [ ] **Step 1:** 失败测试：新 Gateway 空 `ports` 不再 500；K8s refresh/信号扇出仅一次（用 mock 计数断言，不只断言响应）。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 空列表分支先判 `gateway is not None`；删除 `serializer.save()` 后的第二次显式 `save()`；Route 同样处理。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(gateway): avoid duplicate save and empty-ports 500 in upsert"`。

### Task 8: Domain 变更显式触发自动证书刷新

**Files:** `rootfs/api/signals.py:201-213`；`rootfs/api/tests/test_domain.py` 或 `test_certificate*.py`。

**问题：** 自动 TLS + 已有 443 listener 时，添加第二个 Domain 不会进入证书 dnsNames（`change_default_tls()` 返回 False 时只有 `refresh_to_k8s()`，不触发 Gateway post_save）。

- [ ] **Step 1:** 失败测试：自动 TLS 已开启且默认 listener 已存在，添加/删除 Domain 后证书 dnsNames 同步。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** Domain post_save/post_delete 显式调用所属 App 的自动证书刷新（`tls.refresh_certificate_to_k8s()`），不依赖 Gateway.save 间接触发。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(domains): refresh auto certificate on domain changes"`。

### Task 9: Gateway 删除刷新依赖

**Files:** `rootfs/api/signals.py:180-187`；`rootfs/api/tests/test_gateway.py`。

- [ ] **Step 1:** 失败测试：删除 Gateway 后 Issuer parent_refs 与受影响 Route 剔除已删对象。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** Gateway 增加 post_delete 处理（刷新 Issuer 与 Route）；处理 App cascade delete——命名空间删除过程中不做无意义刷新。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(gateway): refresh issuer and routes on gateway deletion"`。

### Task 10: apply_tasks 整批等待 + lambda 晚绑定

**Files:** `rootfs/api/utils.py:222-236`；`rootfs/api/models/app.py:449-465,468-481`；`rootfs/api/tests/test_utils.py`。

**问题：** 首个异常立即抛出且 `executor.shutdown(wait=True)` 被跳过，回滚与未完成任务并发写同一 Deployment。

- [ ] **Step 1:** 失败测试：一个任务失败时，其余任务完成后才抛异常；清理 callback 必执行。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** `apply_tasks()` 用 `with ThreadPoolExecutor(...)` + 整批 `wait()` 后汇总抛出；callback 无论成败注册；`app.py:449-465` 的 `scale_type` lambda 用默认参数固定。
- [ ] **Step 4:** PASS；部署/回滚相关测试不回归。
- [ ] **Step 5:** `git commit -m "fix(utils): wait for all deploy tasks before failing"`。

### Task 11: CacheLock/DeployLock 原子性

**Files:** `rootfs/api/utils.py:299-365`；`rootfs/api/tests/test_lock.py`。

**问题：** `release()` 非原子 get→比较→delete；DeployLock ptype 列表非原子 RMW；未持锁也写回。

- [ ] **Step 1:** 失败测试：锁过期被他人获取后，旧持有者 release 不得删除新锁；并发 release/acquire 不互相覆盖 ptype 列表。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 基于 Valkey/Redis 实现原子 compare-and-delete（Lua `EVAL` 或后端等价能力）；ptype 集合用原子操作或 DB 行锁；仅实际持锁才允许修改受保护数据。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(utils): make cache locks atomic"`。

### Task 12: K8s upsert 仅 404 进 create

**Files:** `rootfs/api/models/gateway.py:107-129,227-244,447-456,470-482`、`service.py:143-157`、`tls.py:89-97,149-161`、`volume.py:139-153,175-187`；对应测试。

- [ ] **Step 1:** 失败测试：get 返回 403/500/网络错误时不得调用 create，原异常保留。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 各 upsert 改为只在明确 404 时 create；收敛为局部辅助（manifest 构造留各模型，不搞通用 Service 层）。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(models): only create on 404 in k8s upserts"`。

### Task 13: 登录上游超时与错误映射

**Files:** `rootfs/api/views/auth.py:60-85`；`rootfs/api/tests/test_authentication.py`。

- [ ] **Step 1:** 失败测试：上游超时/连接失败/5xx → 503（非 500/400）；上游 4xx 按认证契约透传。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** `requests.post()` 加 timeout；网络失败与上游 5xx 映射 503；JSON 解析失败不再误报 400。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(auth): add upstream timeout and correct error mapping"`。

### Task 14: 健康检查 503 + Config 异常压码

**Files:** `rootfs/api/views/health.py:11-27`、`rootfs/api/views/app.py:214-225`；`rootfs/api/tests/test_healthz.py`、`test_config.py`。

- [ ] **Step 1:** 失败测试：readiness 失败返回 503（当前 500）；Config 发布中 `ServiceUnavailable` 不再被压成 400，失败 Config 仍清理。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 健康检查改 APIView 或直接返回 Django 503 响应；Config post_save 不再捕获 `BaseException`，清理后原样抛出（`AlreadyExists` 语义保持）。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(views): correct health-check and config-publish error semantics"`。

---

## Phase 2 — Celery 任务层

### Task 15: 全部任务 id 化 + worker 重载 + on_commit 调度

**Files:** `rootfs/api/tasks.py`；调用方 `views/pods.py:37,67,85`、`views/volume.py:63`、`models/release.py:207`；测试 `api/tests/test_tasks.py`（新建）+ 各既有集成测试。

**Interfaces（新签名，全 JSON 兼容）:**
```python
scale_app(app_id: str, user_id: int, structure: dict)
run_pipeline(release_id: str, ptypes: list | None, force_deploy: bool = False)
restart_app(app_id: str, ptype: str)          # 内部 app.restart(type=ptype)
delete_pod(app_id: str, pod_name: str)
mount_app(app_id: str, user_id: int, volume_id: str, path: dict)
```

- [ ] **Step 1:** 写测试：worker 重载语义（执行时用 DB 现值而非入队快照）；重载遇 `DoesNotExist` 按终态不自动重试；eager 模式下既有 `test_volume_mount/unmount`、`test_pods` 集成链保持。
- [ ] **Step 2:** 确认新测试 FAIL（旧签名不接受 id）。
- [ ] **Step 3:** 改 5 个任务签名与 worker 内重载（`Volume.objects.get(pk=volume_id, app=app)` 限定归属）；所有调用点改传 id；调度统一 `transaction.on_commit(lambda: ...)`；`run_pipeline` 生产者 `list(ptypes) if ptypes is not None else None`。
- [ ] **Step 4:** PASS + 全量相关模块回归。
- [ ] **Step 5:** `git commit -m "refactor(tasks): pass ids instead of model instances"`。

### Task 16: Celery serializer 切 JSON

**Files:** `rootfs/api/settings/celery.py:9-15`。

- [ ] **Step 1:** 配置断言测试：task_serializer/accept_content/result_accept_content 均为 json。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** `task_serializer='json'`、`accept_content={'json'}`、`result_accept_content={'json'}`。**迁移路径写入提交说明与部署文档**：先排空 pickle 消息（或先升 producer 再关 pickle 接收），禁止带旧消息直接切换。
- [ ] **Step 4:** PASS + 任务链回归（依赖 Task 15 的 JSON 兼容参数）。
- [ ] **Step 5:** `git commit -m "fix(celery): switch task serialization to json"`。

### Task 17: 重试语义修复（5 任务）

**Files:** `rootfs/api/tasks.py`；`rootfs/api/models/app.py:168-186,366-409,858-867`。

- [ ] **Step 1:** 失败测试：`restart_app` 暂时性 scheduler 故障→ServiceUnavailable 重试生效；`delete_pod` 非 404 K8s 故障转换 ServiceUnavailable（404 成功忽略）；`mount_app` 裸 raise；`run_pipeline` 明确语义——暂时性 K8s 故障记录状态后重抛（先保证 pipeline run/deploy 可重入），或若 Release 失败即终态则删除无效 autoretry_for。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 实施：`App.restart()` 记录日志后对暂时性故障抛 ServiceUnavailable；`delete_pod` 异常边界转换；`mount_app` 吞异常改裸 raise；`App.pipeline()` 按上面选定语义处理。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(tasks): make retry semantics actually work"`。

### Task 18: dispatch_alert_message 每收件人一任务

**Files:** `rootfs/api/tasks.py:141-160`；`rootfs/api/views/hooks.py:140`。

- [ ] **Step 1:** 失败测试：单收件人失败不影响他人；重试只重试失败收件人（不重复发送）。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 签名改 `dispatch_alert_message(username: str, message: dict)`；hooks 视图 fan-out；仅网络/429/5xx 重试。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(alerts): dispatch messages per recipient"`。

### Task 19: send_app_log 与 App.log() 故障隔离

**Files:** `rootfs/api/tasks.py:32-42`；`rootfs/api/utils.py:125-146`；`rootfs/api/models/app.py:105-108`（8 处模型 log() 同型）。

- [ ] **Step 1:** 失败测试：Quickwit 4xx/5xx 被记录而非静默成功；broker 发布失败不影响业务路径与本地日志。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** `utils.send_app_log()` 检查响应状态；任务删除无效的裸 `retry_kwargs` 或启用真 autoretry（二选一，倾向 best-effort + 明确日志）；`App.log()` 先写本地 logger，`send_app_log` 调度包 `try/except` 隔离 broker 故障。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(logs): isolate log shipping failures from business path"`。

### Task 20: retry_backoff 补齐 + delete_pod 路由

**Files:** `rootfs/api/tasks.py`；`rootfs/api/settings/celery.py:22-79`。

- [ ] **Step 1:** 配置断言测试：暂时性故障任务均有 `retry_backoff=2`、`retry_backoff_max=60`、`retry_jitter=True`；`delete_pod` 有显式路由。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 实施（依赖 Task 17 先修吞异常，否则 backoff 无意义）。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(tasks): add retry backoff and explicit delete_pod route"`。

### Task 21: run_pipeline 超时时限

**Files:** `rootfs/api/settings/celery.py:17`；`rootfs/api/settings/production.py:380-381`。

- [ ] **Step 1:** 失败测试：run_pipeline 的软/硬时限覆盖完整流水线预算（硬 > 单次 watch 3600s + 部署预算；软时限提前留状态写入与锁清理时间）。
- [ ] **Step 2:** 确认 FAIL。
- [ ] **Step 3:** 为 run_pipeline 单独设置 task soft/hard time limit；全局 1800 不动。
- [ ] **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(celery): size pipeline task time limits to watch budget"`。

### Task 22: 删除 HTTP 信号样板

**Files:** `rootfs/api/tasks.py` 全文；`rootfs/api/settings/testing.py:18-22`（如有相关屏蔽）。

**依据：** `request_started`/`request_finished` 的 DB/cache 清理由 Celery Django fixup 在 task postrun 已负责；`got_request_exception` 无接收方。删除而非抽装饰器。

- [ ] **Step 1:** 全量任务测试基线。
- [ ] **Step 2:** 删除随机 UUID + 三个 HTTP 信号发送 + 仅为信号存在的 try/except；任务体重排为直接调用。
- [ ] **Step 3:** 全量任务回归 PASS。
- [ ] **Step 4:** `git commit -m "refactor(tasks): drop redundant http signal boilerplate"`。

---

## Phase 3 — Usage Outbox

> 每任务执行前必读 spec 对应章节；以下为任务锚点，细则以 spec 为准。

### Task 23: 事件工厂 `build_usage_event()`

**Files:** 新建 `rootfs/api/usage.py`、`rootfs/api/tests/test_usage.py`。

**Interfaces:** `build_usage_event(*, app_id, workspace, name, type, unit, usage, kwargs, timestamp, event_key=None) -> dict`（spec §5）；identifier = 8 字段 canonical JSON 的 SHA-256（usage 不入 hash）。

- [ ] **Step 1:** 失败测试：固定 canonical SHA-256 例、数字串归一化、负数/NaN/无穷/坏 UUID/空 name/未知字段/非对象 kwargs 拒绝（spec §14.1）。
- [ ] **Step 2:** FAIL → **Step 3:** 实现（含模块契约 docstring）→ **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "feat(usage): add canonical usage event factory"`。

### Task 24: 模型 producer 迁移

**Files:** `rootfs/api/models/app.py:1232-1254`、`volume.py:74-86`、`gateway.py:163-176`。

**Interfaces:** `to_usage(timestamp, event_key=None)` 委托 `build_usage_event()`；删除旧 App-UUID/Gateway-MD5 identifier；周期 timestamp 按 spec §5.3（App/Gateway 当前小时边界，network/volume 上一完整小时起点）。

- [ ] **Step 1:** 失败测试：不同 ptype/period/Pod/PVC/Gateway/direction → 不同 identifier。
- [ ] **Step 2:** FAIL → **Step 3:** 实现（调用点仍走旧 send_usage，中间态合法）→ **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "refactor(usage): delegate producers to canonical event factory"`。

### Task 25: UsageOutbox 模型 + 迁移 0036

**Files:** 新建 `rootfs/api/models/usage.py`、`rootfs/api/migrations/0036_usageoutbox.py`。

**Interfaces:** 字段 `identifier`(unique 64)、`payload`、`status`(pending/delivered/failed)、`attempts`、`available_at`(indexed)、`delivered_at`、`last_error`(2048 截断)；`(status, available_at)` 复合索引（spec §7）。

- [ ] **Step 1:** 失败测试：字段/唯一约束/索引/状态默认。
- [ ] **Step 2:** FAIL → **Step 3:** 模型 + 手写迁移 → **Step 4:** PASS + `makemigrations --check --dry-run` 干净。
- [ ] **Step 5:** `git commit -m "feat(usage): add UsageOutbox model"`。

### Task 26: enqueue_usage() 事务注册

**Files:** `rootfs/api/usage.py`。

**Interfaces:** `enqueue_usage(events: list[dict], *, available_at: datetime | None = None) -> list[UsageOutbox]`——spec §8 十条规则：URL 未设/空批返回空不写库；>1000 拒绝；先验证后写；identifier 幂等；同 id 同 payload 返回既有行不重置退避；同 id 异 payload 抛 DryccException 整批回滚；`transaction.on_commit()` 后才调度 send_usage。

- [ ] **Step 1:** 失败测试按 spec §14.2：提交后才调度（`captureOnCommitCallbacks` 显式执行）、回滚无行无投递、重复注册、冲突整批回滚、空批/1001 批、无 Manager URL 零副作用。
- [ ] **Step 2:** FAIL → **Step 3:** 实现 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "feat(usage): add transactional outbox enrollment"`。

### Task 27: producer 切换到 enqueue_usage

**Files:** `rootfs/api/signals.py:140-149,227-247`；4 个 `upload_{app,gateway,volume,network}_usage.py` 命令。

**关键决策（审查修正已并入）：**
- Config 信号用 **`instance.app.to_usage(...)`**（Config 无 to_usage）；
- signal 保留现有 `ManagerAPI().enabled and ...` 守卫（disabled 时 to_usage 不执行的短路不变）；
- 实时事件 fresh `event_key=uuid.uuid4().hex`；
- 命令 `enqueue_usage(batch, available_at=start_time + timedelta(seconds=random.randint(1, 3600)))`（ETA 基准=命令启动时刻，语义不变）；
- 命令顶部改轻量谓词早退（不再构造 ManagerAPI——消除 N+1 认证 I/O）；
- `len(batch) >= 1000` flush；空批不入队。

- [ ] **Step 1:** 失败测试：三类 signal 触发/非触发条件（update_fields/created 精确）、disabled 时 to_usage 完全不被调用、命令 enabled 路径精确 payload+调用次数。
- [ ] **Step 2:** FAIL → **Step 3:** 实现 + signals.py 契约 docstring 修正（替换错误的 "Data models for the Drycc API."）→ **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "refactor(usage): route producers through outbox"`。

### Task 28: ManagerAPI.send_usage 202 契约

**Files:** `rootfs/api/clients.py:93-98`。

- [ ] **Step 1:** 失败测试：202 返回解码 body；非 202 抛错；禁自动重定向；超时保留；空 URL 视为 disabled。
- [ ] **Step 2:** FAIL → **Step 3:** 实现；`get_status()` 补精确方法级 docstring（仅 Timeout fail-open、合成结果缓存 1800s、缺 is_active 默认放行——不改行为）→ **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(clients): require 202 and validate usage responses"`。

### Task 29: deliver_pending_usage() + claim lease

**Files:** `rootfs/api/usage.py`。

**Interfaces:** `deliver_pending_usage(limit: int = 1000) -> int`；spec §9.1 协议（select_for_update skip_locked → attempts+1、available_at+10min → 事务外 HTTP → 新事务落终态）；§10.3 全映射表（accepted/pending/duplicate→delivered；rejected→该事件 failed；401/403/429/5xx/网络→pending 退避；400/409/422/其他永久 4xx/意外重定向→整批 failed）；退避 60–3600s 有界抖动无上限；迟到 worker 完成不得回退终态；日志只记 identifier/状态/计数/HTTP 状态/消毒错误。

- [ ] **Step 1:** 失败测试按 spec §14.3：四状态、部分批次、重复/冲突、ack 丢失→duplicate、缺失/未知/重复响应 id、畸形 JSON、非 202、超时/401/429/5xx/永久 4xx、claim 互斥/租约过期/进程重启、终态不回退、日志消毒。
- [ ] **Step 2:** FAIL → **Step 3:** 实现 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "feat(usage): add leased outbox delivery"`。

### Task 30: send_usage 变 trigger-only

**Files:** `rootfs/api/tasks.py:13-29`。

- [ ] **Step 1:** 失败测试：任务无 payload 参数，仅调一次 `deliver_pending_usage()`；任务名/路由不变。
- [ ] **Step 2:** FAIL → **Step 3:** 实现（去 32 次重试依赖；tasks.py 契约 docstring 落笔）→ **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "refactor(tasks): make send_usage a trigger-only wrapper"`。

### Task 31: upload_pending_usage 恢复命令

**Files:** 新建 `rootfs/api/management/commands/upload_pending_usage.py`。

- [ ] **Step 1:** 失败测试：循环 drain 至无 due pending（退避不 busy-loop）；purge 7 天前 delivered（`DRYCC_USAGE_OUTBOX_RETENTION_SECONDS` 默认 604800）；pending/failed 永保留；`--retry-failed` 仅显式调用重置 failed→pending。
- [ ] **Step 2:** FAIL → **Step 3:** 实现 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "feat(usage): add outbox recovery and retention command"`。

### Task 32: chart 接线

**Files:** `charts/controller/templates/_helpers.tpl`、`charts/controller/templates/controller-cronjob-usage-outbox.yaml`（新建，参照 `controller-cronjob-hourly.yaml`）、`charts/controller/values.yaml`。

- [ ] **Step 1:** 渲染断言：`workflowManagerUrl` 非空时 API/Celery/hourly producers/恢复 Job 均含 `WORKFLOW_MANAGER_URL`；恢复 CronJob `*/5 * * * *`、`concurrencyPolicy: Forbid`、`restartPolicy: OnFailure`、history 1；community（空 URL）无此 env 无此 CronJob。
- [ ] **Step 2:** FAIL → **Step 3:** 实现（env helper 单一引用约定）→ **Step 4:** `helm template` 双模式渲染断言 PASS。
- [ ] **Step 5:** `git commit -m "feat(charts): wire manager url and usage outbox recovery cronjob"`。

---

## Phase 4 — 结构收敛

### Task 33: mount 纯重构（B）

**Files:** `rootfs/api/models/app.py:358-364`、`rootfs/api/tasks.py`、`rootfs/api/tests/test_volume.py`。

**铁律：严格保持原顺序** merge → `volume.save()` → structure 推导 → Release/Build 校验 → `_mount()`（校验提前会改变无 build 时落库结果）。

- [ ] **Step 1:** 模型级测试：`build_deploy()` + `refresh_from_db()` 夹具；先 mount 后 unmount（`{"web": None}`）；同时断言 DB path 与 scheduler patch 目标；docstring 注明"受信任内部接口，path 须经视图校验"。
- [ ] **Step 2:** FAIL → **Step 3:** `App.mount(user, volume, path)` 签名变更（唯一调用方是任务）+ 任务变薄包装 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "refactor(apps): move mount orchestration into App.mount"`。

### Task 34: 视图业务逻辑下沉

**Files:** `rootfs/api/views/workspace.py:186-206`（邀请）、`views/app.py:173-212`（Config 发布编排）、`views/app.py:247-261`（Release ptype 推导）、`views/pods.py:70-80`（Ptype 清理判断）、`views/metrics.py:67-95`（指标身份加工→monitor）。

- [ ] **Step 1:** 各点补行为测试（含重复邀请响应返回真实对象、Config 发布失败清理、非法 ptype 拒绝）。
- [ ] **Step 2:** FAIL → **Step 3:** 分别下沉为 `WorkspaceInvitation`/`Config`/`Release`/`App` 模型方法与 `monitor` 函数；视图只校验输入并调一个模型方法 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "refactor(views): move business rules onto models"`。

### Task 35: get_object() 权限契约补齐

**Files:** `rootfs/api/views/app.py:32-33,47-55,233-236`、`settings.py:25-37,50-51,72-75`、`gateway.py:20-21,48-49`、`addon.py:100-103`。

- [ ] **Step 1:** 测试：各资源非成员/viewer/archived 场景的对象权限行为（404/403/409 按 HasAppAccess 语义）。
- [ ] **Step 2:** FAIL → **Step 3:** 参照 `AppVolumesViewSet`/`AddonInstanceViewSet` 补显式 `check_object_permissions()`，复用已解析 App 避免重复查询 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "refactor(views): enforce object permission checks in get_object"`。

### Task 36: 统一 Kube→HTTP 异常边界

**Files:** `rootfs/api/exceptions.py`、`rootfs/api/views/addon.py:44-56`、`views/settings.py:29-37`。

- [ ] **Step 1:** 失败测试：Kube 404→NotFound、409→Conflict、连接/上游不可用→503；AddonClass 列表故障不再表现为空目录；统一错误响应格式（`error` vs `detail` 不再双轨）；IDN 裸 except 收窄为具体编码异常。
- [ ] **Step 2:** FAIL → **Step 3:** 统一翻译层实现 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "refactor(exceptions): unify kubernetes error translation"`。

### Task 37: action 输入校验 serializer 化

**Files:** `rootfs/api/views/app.py:99-100`、`pods.py:34-35`、`hooks.py:91-92,116-117`、`admission.py:21-24`、`auth.py:92-99`、`metrics.py:178-187`。

- [ ] **Step 1:** 失败测试：空 body/错误类型/缺字段/非法数字均 400（当前 500）。
- [ ] **Step 2:** FAIL → **Step 3:** 写 action 配专用 serializer；原始 JSON 接口边界显式转换 JSON/Unicode/缺字段错误 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "refactor(views): validate custom action input with serializers"`。

### Task 38: App 级 refresh_networking() 统一入口

**Files:** `rootfs/api/signals.py`、`rootfs/api/models/gateway.py:104,130-132,246-260,307-314,395-403`。

- [ ] **Step 1:** 失败测试：TLS/Domain/Gateway/Route 变化时每资源最多刷新一次（计数断言，消 O(Gateway×Route) 扇出）；预取 TLS/Domain/Certificate/Service 消除 N+1。
- [ ] **Step 2:** FAIL → **Step 3:** 新增 App 级 `refresh_networking()`：预取+按资源 key 去重；信号只登记变化，不再相互 save 编排资源图 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "refactor(networking): deduplicate refresh fan-out behind app entry point"`。

### Task 39: DB/K8s 边界——校验先于副作用

**Files:** `rootfs/api/models/volume.py:46-53`、`appsettings.py:83-107,155-180`、`tls.py:118-121`、`domain.py:28-37`。

- [ ] **Step 1:** 失败测试：`check_path()` 失败时不发生 PV/PVC 写操作；事务回滚后无 K8s 漂移。
- [ ] **Step 2:** FAIL → **Step 3:** 所有输入与跨对象校验前移到外部副作用之前；信号中的跨模型刷新改 `transaction.on_commit()` 幂等操作 → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(models): validate before kubernetes side effects"`。

### Task 40: Scheduler Resource 基类收敛

**Files:** `rootfs/scheduler/resources/__resource.py` 及偏离资源（daemonset/statefulset/gateway/deployment/pod/rc/rs/service/hpa/cert_manager/events/secret/namespace/addon）。

- [ ] **Step 1:** 契约测试：统一签名（`ignore_exception`、`**kwargs`、集群级省略 namespace）；`namespace.py` 参数名修正；默认值保持现状（**不机械全局替换**）。
- [ ] **Step 2:** FAIL → **Step 3:** 基类补 `_resource_url()`/`_get_response()`/`_merge_patch()`/`_delete_response()` 受保护辅助；简单资源复用基类 get/delete；特化 override 保留 → **Step 4:** PASS + `scheduler.tests` 回归。
- [ ] **Step 5:** `git commit -m "refactor(scheduler): converge resource crud contracts"`。

### Task 41: utils.py 拆分 + 切断反向依赖

**Files:** `rootfs/api/utils.py`；`scheduler/__init__.py:14`、`resources/pod.py:12`、`pvc.py:3`、`pv.py:3`、`networkpolicy.py:1`、`resourcequota.py:1`。

- [ ] **Step 1:** 无 Django 依赖的数据函数（jsonpath/dict_diff/dict_merge）移到中性模块，scheduler 改为不 import api.utils；`validate_*` → `api/validators.py`；锁 → `api/locks.py`；`generate_app_name`/`fingerprint`/`unit_to_bytes` 归回 App/Key/Volume 域；`SyncIterToAsyncIter` 确认无调用方后删除。
- [ ] **Step 2:** 全量回归 PASS（纯移动，行为不变）。
- [ ] **Step 3:** `git commit -m "refactor(utils): split by responsibility and drop scheduler back-imports"`。

---

## Phase 5 — 收尾

### Task 42: 长函数拆分

**Files:** `scheduler/resources/deployment.py:218-300,353-416,35-100,517-537`、`pod.py:135-198,293-313`、`api/models/app.py:442-497,722-769,366-409,1379-1401`、`config.py:221-250`、`gateway.py:484-525`。

- [ ] **Step 1:** 按审计建议拆分为决策阶段函数（如 `in_progress()` → `_load_rollout_context`/`_calculate_rollout_timeout`/`_get_latest_replicaset`/`_rollout_decision`）；行为不变。
- [ ] **Step 2:** 全量回归 PASS → **Step 3:** `git commit -m "refactor: split long functions into decision stages"`。

### Task 43: mock.py 重复初始化 + field selector 对齐

**Files:** `scheduler/mock.py:1115-1212`、`568-667`。

- [ ] **Step 1:** 失败测试：初始化预置只执行一次；`filter_data()` 使用 `filters['fields']` 与生产端 `query_params()` 行为一致。
- [ ] **Step 2:** FAIL → **Step 3:** 删重复预置、复用父类资源注册、对齐 field selector → **Step 4:** 全量回归 PASS。
- [ ] **Step 5:** `git commit -m "fix(mock): deduplicate init and honor field selectors"`。

### Task 44: Consumers 全局配置隔离

**Files:** `rootfs/api/consumers.py:71-81`。

- [ ] **Step 1:** 失败测试：连续两次 consumer 访问不互相覆盖进程级 `Configuration`。
- [ ] **Step 2:** FAIL → **Step 3:** 改 `ApiClient(configuration=config)` 独立实例，不调用 `set_default()` → **Step 4:** PASS。
- [ ] **Step 5:** `git commit -m "fix(consumers): avoid process-global kubernetes configuration"`。

### Task 45: 契约 docstring 补齐 + 全量回归

**Files:** `rootfs/api/clients.py`（模块级）、`rootfs/api/views/__init__.py`（保持 re-export 契约描述）、`AGENTS.md`（结构变更同步）。

- [ ] **Step 1:** 补齐剩余契约 docstring（dashboard 纪律：写明模块职责、调用面、不变量）。
- [ ] **Step 2:** 全量验证：
```bash
cd rootfs && ../.venv/bin/flake8 api
../.venv/bin/python manage.py makemigrations --settings=api.settings.testing --check --dry-run
../.venv/bin/python manage.py test --settings=api.settings.testing --noinput api scheduler.tests
```
- [ ] **Step 3:** `git commit -m "docs: add contract docstrings and update agent instructions"`。

---

## 明确排除（单独立项，不在本计划）

- mock K8s 控制面全面重写 / envtest 真实 API 契约测试。
- Scheduler 全量类型化 manifest / 部署参数对象推广。
- DB→K8s 通用持久化 outbox（区别于 Phase 3 的 usage outbox）。
- Workflow 仓库实施计划对齐（spec §15 要求的跨仓库文档动作，随 Phase 3 同步进行）。

## 执行顺序与合并策略

Phase 1 → 2 → 3 → 4 → 5 顺序执行；Phase 1 内部任务互不依赖可并行，Phase 2 的 Task 15 → 16 有依赖、17 → 20 有依赖；Phase 3 的 23 → 24 → 25 → 26 → 27 严格顺序，28/29/30/31/32 随后。每阶段结束跑全量回归后合并。
