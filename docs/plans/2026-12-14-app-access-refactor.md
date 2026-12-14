# App 访问权限收敛与商业门禁边界实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 收敛 App 访问权限架构：删除归档重构遗留的空壳 override；补上商业门禁的真实缺口（App 创建/转移查 Workspace 商业状态）并先行加固 `ManagerAPI.get_status()` 失败策略；用既有测试矩阵钉住"`get_object()` 必须授权"约定并补两个漏测 viewset。

**架构原则（本计划的边界裁定）：** 远程商业检查跟在"资源消耗"后面，不跟在"实体登记"后面——认证查 user status（已有）、Workspace 创建只做本地授权（永远不查远程，新 workspace 在 Dashboard 必然 unknown）、**App 创建/转移查 workspace status（本计划补上）**、App 及子资源访问查归档 + workspace status（已有）。

**Tech Stack:** Django 5.2 / DRF 3.18 / PostgreSQL / Valkey / requests。

**Spec:** `docs/specs/2026-11-18-controller-commercial-status-design.md`（§4/§7 失败策略与 §6.1 调用方语义是权威依据）。

## Global Constraints

- AGENTS.md 是约定单一事实源：fat model、flake8 99 列 / 复杂度 max 12、单引号。
- 测试命令：`cd rootfs && DRYCC_DATABASE_URL='postgres://postgres:@127.0.0.1:5432/postgres' DRYCC_VALKEY_URL='redis://:@127.0.0.1:6379' ../.venv/bin/python manage.py test --settings=api.settings.testing --noinput <modules>`（本地 devservices 容器，postgres trust 认证）。
- 每任务独立提交，conventional commit 风格；提交前跑 `../.venv/bin/flake8 <改动文件>`。
- 404/403/409 语义、hooks、consumers、`get_object()` 的 11 处手动检查**全部不动**（对抗式审核已否决前门与模板方法方案）。
- 已核实事实（不要重新质疑）：全库只有 `AppViewSet.perform_create`（app.py:146）把 Workspace 对象传给 `HasAppAccess`；testing.py 默认 Manager 关闭（`WORKFLOW_MANAGER_URL` 注释掉）；`custom_exception_handler` 能把 `Http404`/`ServiceUnavailable` 转成统一错误信封。

## Review Focus

1. **fail-open 的方向性**：瞬态故障（Timeout/ConnectionError/5xx）→ 放行且**不缓存**；4xx/非法响应 → `ServiceUnavailable`。不能反过来把 4xx 也变成放行（现状 bug：`is_active` 缺失默认 True）。
2. **认证链路共享变更**：`get_user_status` 走同一 `get_status`，加固后用户认证的失败模式变化必须被 `test_authentication.py` 覆盖。
3. **鸡生蛋守卫**：任何地方都不得对"尚不存在/尚无绑定"的 workspace 调 status 检查来阻止创建；unknown workspace 的 App 创建被拒是**接受的商业模型**（先绑定支付再开 app），需要测试钉死。
4. **消息透传**：inactive 的 manager message 原样进入 403 信封；sanitized 日志不得含 token/密钥。
5. **测试矩阵注册规则**：新增带自定义 `get_object()` 的 app-scoped viewset 必须进 `TestAppScopedObjectPermissions.object_cases`。

---

### Task 1: 删除 BaseAppViewSet 空壳 override（Stage 0）

**Files:** `rootfs/api/viewsets.py:46-67`；测试锚点 `rootfs/api/tests/test_app_archive.py`。

**背景:** `check_object_permissions` override 只剩 `super()` 透传，是 f93e0580 归档重构把逻辑迁入 `HasAppAccess` 后的残留。DRF 默认实现逐字节等价。

- [ ] **Step 1:** 跑 `api.tests.test_app_archive` 确认基线 PASS。
- [ ] **Step 2:** 删除 `viewsets.py` 66-67 行（整个 `def check_object_permissions` 方法）。
- [ ] **Step 3:** 跑 `api.tests.test_app_archive` 确认仍 PASS（特别是 `test_non_app_object_is_configuration_error`——`ImproperlyConfigured` 来自 `HasAppAccess`，经 DRF 默认路径触发）。
- [ ] **Step 4:** `../.venv/bin/flake8 api/viewsets.py`；提交 `git commit -m "refactor(viewsets): drop dead check_object_permissions override"`。

### Task 2: Manager 失败策略加固 + Workspace 商业状态延伸（Stage 1）

**Files:** `rootfs/api/clients.py:129-151`、`rootfs/api/permissions.py:27-48`、`rootfs/api/views/app.py:149-163`；测试 `rootfs/api/tests/test_clients.py`、`rootfs/api/tests/test_app_archive.py`、`rootfs/api/tests/test_app.py`、`rootfs/api/tests/test_authentication.py`、`AGENTS.md`。

**背景:** ① `get_status` 只 catch `Timeout`：ConnectionError→500、5xx HTML→JSONDecodeError→500、4xx JSON `{}`→默认放行——设计文档 §7 已列为 target。② App 创建/转移不查 Workspace 商业状态：欠费 workspace 仍能开通新 K8s 足迹（namespace/quota/networkpolicy）。

**新语义（设计文档 §7）:**

| 情况 | 行为 |
|---|---|
| Manager 未配置 | `(True, None)`，无 HTTP（不变） |
| 合法 200 且 `is_active` 为 bool | 缓存（仅此情况写缓存）并返回 |
| Timeout / ConnectionError / HTTP ≥500 | 瞬态 fail-open：`(True, 消息)`，**不写缓存** |
| 认证失败 / 其他 4xx / 非 200 | `ServiceUnavailable` |
| 200 但 JSON 非法、非 dict、缺 `is_active`、非 bool、`message` 非 str | `ServiceUnavailable` |

- [ ] **Step 1（RED clients）:** `test_clients.py` 新增失败矩阵：Timeout/ConnectionError/500/503-HTML → fail-open 且 `cache.set` 未调用；401/404 → `ServiceUnavailable`；非 JSON/list/缺 `is_active`/非 bool → `ServiceUnavailable`；合法 active/inactive → 精确元组 + `cache.set` 一次；缓存命中 → 无 HTTP。跑测试确认 FAIL（现状 4xx/缺失字段放行、ConnectionError 抛未捕获异常）。
- [ ] **Step 2（GREEN clients）:** 重写 `get_status()` 按上表；`from api.exceptions import ServiceUnavailable`（无循环导入）。docstring 与模块头第 10 行同步更新。跑 Step 1 测试 PASS。
- [ ] **Step 3:** 核对 `test_authentication.py` 与 `get_user_status` 共享路径的既有用例，按新语义修正期望并全跑。
- [ ] **Step 4（RED permissions）:** `test_app_archive.py` 新增 `test_workspace_object_checks_manager_workspace_status`：Workspace 对象 + mock `get_workspace_status` 返回 `(False, 'workspace inactive')` → `PermissionDenied`（消息一致、以 slug 调用、调用方 action 为 create 的角色要求）；成功路径返回 True。跑确认 FAIL（现状对 Workspace 对象直接放行）。
- [ ] **Step 5（GREEN permissions）:** `HasAppAccess`：`has_object_permission` 加 `isinstance(obj, Workspace)` 分支；抽 `_check_workspace_status(workspace_id)` 供 `_has_app_access` 与 Workspace 分支复用。跑 Step 4 PASS。
- [ ] **Step 6（RED transfer/create）:** `test_app.py`：① Manager 开启 + workspace inactive 时 `POST /v2/apps` → 403（App 未创建、无 namespace scheduler 调用）；② 转移到 inactive 目标 → 403、workspace 不变；③ Manager timeout 时创建允许（fail-open 钉死）。跑确认 FAIL（现状创建/转移成功）。
- [ ] **Step 7（GREEN transfer）:** `AppViewSet.update()`：目标 admin 检查后、`transfer_to()` 前加 `self.check_object_permissions(self.request, workspace)`。跑 Step 6 PASS（①③ 由 Step 5 的 Workspace 分支自然生效）。
- [ ] **Step 8:** 检查点：`test_config.py:169,569,589,615,636`、`test_volume.py:220-298`、`test_app.py:1061` 等开启 `WORKFLOW_MANAGER_URL` 的用例如在 settings 上下文内创建 App，补 mock `get_workspace_status`。
- [ ] **Step 9:** AGENTS.md：Workspace 对象语义句改为"App 创建与转移目标还需 Manager Workspace 状态"；补 `get_status` 失败策略与 accepted-risk（fail-open + 缓存非硬边界）；注明"实体登记不查远程、资源消耗才查"边界。全量 `api scheduler.tests`；flake8；提交 `feat(perms): gate app create and transfer on workspace commercial status`。
- [ ] **Step 10（收尾）:** 上线前跨仓验证 Dashboard 对 unknown workspace 的响应（记录于 AGENTS.md 备注，不阻塞本提交）。

### Task 3: 测试矩阵补全（Stage 2）

**Files:** `rootfs/api/tests/test_perm.py:213-301`、`AGENTS.md`。

**背景:** `TestAppScopedObjectPermissions` 是"每个自定义 `get_object()` 必须授权"的执行者，但 `object_cases` 漏了 `AppVolumesViewSet`（volume.py:20-25）与 `AddonInstanceViewSet`（addon.py:72-77）。生产代码不动。

- [ ] **Step 1:** setUp 补 Volume fixture（字段参照 `test_volume.py` 既有构造）；`object_cases` 追加 `('volume', AppVolumesViewSet, {'name': 'test-volume'})` 与 `('addon instance', AddonInstanceViewSet, {'name': 'test-addon'})`（复用已有 addon fixture）。
- [ ] **Step 2:** 跑 `api.tests.test_perm`：两个新 case 必须通过既有四组断言（非成员 PermissionDenied、viewer 写 PermissionDenied、归档 Conflict、viewer 读成功）。若有失败 → 生产代码有 bug，按 systematic-debugging 处理。
- [ ] **Step 3:** 类 docstring 补注册规则："新增带自定义 `get_object()` 的 app-scoped viewset 必须加入 `object_cases`"。
- [ ] **Step 4:** AGENTS.md 权限规则补半句"并在 `TestAppScopedObjectPermissions.object_cases` 注册"；归档一节"`BaseAppViewSet.check_object_permissions()`"表述改为"经 `HasAppAccess`（由 `check_object_permissions` 调用）"。全量 `api scheduler.tests`；flake8；提交 `test(perms): cover volume and addon instance object permissions`。

---

## 明确排除（对抗式审核裁决，不做）

- `HasAppAccess.has_permission` 请求级前门：三 critic 一致否决（存在性枚举、throttle 顺序、OPTIONS 行为、双重执行）。
- checked template method（`_get_object`）：单调用点抽象，过度设计。
- Workspace 创建的远程检查：鸡生蛋（新 workspace 在 Dashboard 必然 unknown → 永远创建不出来）；如未来需要"创建即开通"，正确形态是商业开通调用（跨仓独立立项）。
- pre-existing 项：Filer 裸 webdav 代理、Consumers 1h 权限缓存、子资源非成员 403 vs AppViewSet 404 不一致——记录不动。

## 执行顺序

Task 1 → Task 2 → Task 3，各自独立提交。全量验证命令见 Global Constraints。
