# ADR-0186：驱动鉴权失败源点异常上报

- **状态**：已采纳，待驱动运行验证
- **日期**：2026-11-13
- **涉及组件**：`Security/DrvSecurity.cpp`、`Core/DriverCore.cpp`、`Diagnostics/ExceptionReporter.cpp`

## 上下文

`DrvSecurity::ValidateToken` 的动态 Token 不匹配、`UserVar` 未就绪和时间步为零分支此前只写 `DBG`。设备创建路径仅覆盖部分拒绝结果，导致直接调用鉴权例程时异常遥测不完整；Token 不匹配还可能由上层再次上报形成级联重复。

## 决策

1. 在 `DrvSecurity::ValidateToken` 的每个失败分支直接调用 `ExceptionReporter::Report` / `ReportFormat`。
2. Token 不匹配统一使用 `STATUS_ACCESS_DENIED`，并携带 PID、收到的 Token、中心计数器和窗口；运行态配置错误分别使用 `STATUS_DEVICE_NOT_READY` 与 `STATUS_INVALID_DEVICE_STATE`。
3. `DriverCore::DispatchCreate` 保留拒绝状态返回，但删除 Token 不匹配的重复上报，遵循“底层报根因，上层只传码”。
4. `NO_AUTH` 编译分支保持原有调试语义，不把可选载荷解析失败伪装成生产鉴权失败。

## 验证与约束

- 静态分支测试覆盖 `token_mismatch+user_var_null+step_zero`，修改后 3 个失败分支均产生 1 条源点上报。
- 上报继续使用既有 `ExceptionReporter` 异步队列，不在鉴权热路径执行同步网络 I/O。
- 真机驱动加载、跨版本 IRQL 与上报链路仍需运行验证。
