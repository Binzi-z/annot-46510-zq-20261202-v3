# 隔离取证三层只读工作模型 · 验收工具

仅依赖 Windows Go 标准库（`go1.22+`，实测 `go1.27`）实现的命令行验收工具。仓库内的
`testdata/` 与 `fixture.json` 均为本地合成输入，不含真实取证数据。

## 1. 领域模型与术语

题面的取证叙述对应一个确定的组合模型：

| 题面概念 | 模型实体 | 语义 |
| --- | --- | --- |
| 底层页 | `Page` | 全局唯一 ID 的只读存储单位；`withdrawable=false` 的页不允许合法撤回 |
| 三种只读工作层级 | `Record.Layer ∈ {1,2,3}` | 校验记录所属层；同一页可被多层记录共用（跨层同页） |
| 校验记录 / 恢复路径 | `Record` | 引用一组页；**当且仅当全部引用页常驻时记录存活** |
| 虚构封存材料 | `Material` | 可由其**任一存活记录**恢复 |
| 常驻页集合 | 页位向量 | 未被撤回的页；要求能恢复全部材料 |

两个核心问题：

1. **最小常驻页集**：能让每个材料至少有一条存活记录的最小页集合（带可选容量约束 `capacity`）。
2. **单页撤回鲁棒性**：枚举每个合法可撤回页被单点撤回后的影响，给出“任何单页合法撤回后仍可验真”的材料集合。

## 2. 目录结构

```
forensic/        求解器、规范化模型、鲁棒性分析、证书生成、增量重查引擎
certverify/      独立复验器：不导入 forensic，自行重放全部规则
cmd/forensic/    CLI（求解 + 出证书 + 自复验；以及 -verify-only）
testdata/        四个手工夹具（覆盖题面全部规定场景）
forensic/*_test.go  单元/端到端测试，含与朴素穷举的逐子集对拍
```

## 3. 用法

```powershell
go build -o forensic.exe ./cmd/forensic

# 求解并生成报告与证书（证书默认写到 <in>.cert.json，并立即自复验）
.\forensic.exe -in testdata\capacity_tie.json -report report.json

# 只做独立复验：不经过求解器代码路径，仅用原始输入 + 证书重新计算
.\forensic.exe -in testdata\capacity_tie.json -verify-only
```

测试：

```powershell
go test ./... -count=1
go vet ./...
```

## 4. 输入形状与规范化（确定性）

```json
{
  "case_id": "...", "capacity": 3,
  "pages":   [{"id": "P1", "layer": 1, "withdrawable": true}],
  "records": [{"id": "R1", "layer": 1, "material": "M1", "pages": ["P1", "P2"]}]
}
```

规范化规则在 `forensic.Build` 与 `certverify.normalize` 两侧独立实现、逐条对应，
全部偏差写入 `diagnostics`，且不改变求解语义：

- `DUPLICATE_PAGE` 重复页声明：保留首次声明。
- `DUPLICATE_RECORD_ID` 重复/缺省记录 ID：按全局出现次序改写为 `ID#n`，保证全案例唯一。
- `DUPLICATE_PAGE_INDEX` 记录内重复页索引：去重。
- `UNKNOWN_PAGE_AUTOREGISTERED` 引用未声明页：自动登记为可撤回、无归属层页。
- `REDUNDANT_RECORD` 同材料下页集合完全相同的记录：折叠。
- `CROSS_LAYER_PAGE` 跨层同页：给出该页的层跨度，提示撤回会同时影响多层路径。

## 5. 最优性证书（可独立检查）

证书的核心原则：**验证器不信任求解器的任何结论，只信任原始输入与证书里可重放的见证**。
输入先经“解码 → 规范 JSON 重编码 → sha256”得到 `input_digest`，验证器独立复算同一摘要。

三种证明类型（由页空间规模与结构自动选择）：

### 5.1 `ENUMERATION`（页空间 ≤ 24）

对全部 `2^n` 个页子集按确定顺序独立判定可行性，用哈希链
`h_i = sha256(h_{i-1} | canonical({subset, feasible, size}))` 聚合为 `root_hash`。
验证器重放整条链：哈希一致即证明可行性表未被篡改，进而独立确认

- 不存在比 `optimal_size` 更小的可行集（**最优性**）；
- `claimed_optima` 与全部最小可行集完全一致（**完备性**，无遗漏、无多余）。

### 5.2 `FORCING_RESIDUAL`（大页空间）

单记录材料的全部页是任何可行集的**必要成员**（强迫前缀）；把这些页固定后，
残差材料通常只涉及少量自由页，对自由页空间再做完整子集穷举。
验证器独立推出同一强迫集、同一自由页空间并重放哈希链，结论仍是严密的
`|forced| + residual_min = optimal_size`，而非近似界。

### 5.3 `PACKING_PARTIAL`（残差自由页仍超阈值且无强迫结构）

退化为诚实标注的非完备证明：仅给出贪心不相交记录打包下界，`optima_complete=false`，
并在 `packing_proof.airtight` 标明下界是否恰好触及最优值。合成夹具不会落入这一档。

### 5.4 “路径数量足够” ≠ “底层来源真正独立”

每个材料同时给出两个数：

- `record_count`：恢复路径（记录）条数；
- `max_disjoint_records`：**两两页不相交**记录的最大数量（精确 DFS 打包，附见证）。

分类规则：

- `FRAGILE`：存在一个合法可撤回页出现在全部记录中（致命单点）。路径再多也无独立性。
- `INTERLOCKING`：无致命单点，但记录间仍有共享页；任意单页撤回都有幸存记录。
- `INDEPENDENT`：记录两两页不相交，路径数量与底层来源独立性同时成立。

> 设计上的关键教训：跨材料的“不相交残差打包”**不能**当作分支定界的增量下界——
> 不同材料的残差记录允许共用同一页（一页同时救活多条材料路径），强行要求不相交会
> 高估所需页数并错误剪枝。因此 DFS 内部只保留 `|chosen| > best` 这一安全剪枝，
> 不相交打包只用于根结点的、可独立验证的下界见证。

## 6. 单页撤回：只影响共享分支

`withdrawal_impacts` 对每个合法可撤回页给出：失效记录、受影响材料、被杀死材料，
以及页的层归属与跨层跨度。撤回**只使引用该页的记录失效**，不引用该页的分支原样存活；
验证器按页→记录引用关系独立复算全部条目（含层字段）。不可撤回页不出现在枚举中。

## 7. 增量重查引擎与规模夹具

`forensic.Engine` 维护常驻集与按记录/材料的存活缓存。局部页变化时，实际重查范围
被严格限制在“引用变化页的记录闭包”及其材料，闭包之外一律走缓存：

- `touched_records`：候选重查记录（引用变化页）；
- `rechecked_records` / `rechecked_materials`：实际重查范围；
- `cached_records` / `cached_materials`：沿用缓存结论的数量；
- 幂等变化（页已是目标状态）产生**零重查**；
- 撤回不可撤回页直接报错且不触发任何重查。

## 8. 夹具与测试场景对照

| 夹具 | 覆盖的规定场景 |
| --- | --- |
| `dup_cross_layer.json` | 重复页声明、重复记录 ID、记录内重复索引、未知页登记、同集折叠、跨层同页 |
| `withdrawal_branches.json` | 撤回只影响共享分支；FRAGILE / INTERLOCKING / INDEPENDENT 三类；不可撤回页 |
| `capacity_tie.json` | 多组最优解同时达到容量约束；容量压到 K* 以下时 `within_capacity=false` |
| `scale_recheck.json` | 26 页越过穷举阈值（走 FORCING_RESIDUAL）；局部变化的实际重查候选范围计量 |

测试还包含：证明类型阈值边界、求解器与朴素 `2^n` 穷举的最优值/最优集族对拍、
证书篡改必须被独立验证器拒绝（`TestCertificateTamperDetection`）。
