# ADR-0188: 内核 ECDSA-P256 验签 Jacobian 射影坐标优化

- **状态**: 已采纳
- **日期**: 2026-12-01
- **关联模块**: `MainDrv/Security/CryptoPrimitives.cpp`

## 1. 背景与问题
在 `ADR-0187` 中引入的零 IAT 纯 C 内核 NIST P-256 ECDSA 验签 `Utils::VerifyServerEcdsaP256` 原先采用仿射坐标逐点倍加与点加，每次迭代均需执行模逆运算（`ModInv`），在内核高频/启动校验路径中计算开销较大；同时文件中存在未使用的 `P256_PUB_X` / `P256_PUB_Y` 冗余常量。

## 2. 决策
1. 将 `Utils::VerifyServerEcdsaP256` 内部椭圆曲线点运算升级为 **Jacobian 射影坐标**（`EcDoubleJac` / `EcAddJac` / `EcMulJac`），将整次标量乘过程中的模逆次数收敛至**最终还原仿射坐标时的单次 `ModInv`**。
2. 删除未使用的 `P256_PUB_X` / `P256_PUB_Y` 冗余常量，保持零 IAT 约束不变。

## 3. 验证与影响
- `MSBuild.exe E:\Project\Drv\MainDrv\Machenike.vcxproj /p:Configuration=Release /p:Platform=x64` 编译 0 警告 0 错误通过，并完成 `i225v.sys` 自动签名。
- 严格遵循零 IAT 约束，未引入 `cng.lib` / `ksecdd.lib` 等外部加密库依赖。
