package forensic_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"example.invalid/fixture46510/certverify"
	"example.invalid/fixture46510/forensic"
)

func loadFixture(t *testing.T, name string) ([]byte, *forensic.Input) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	in, err := forensic.LoadInput(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, in
}

func build(t *testing.T, in *forensic.Input) *forensic.Case {
	t.Helper()
	c, err := forensic.Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return c
}

func diagCodes(c *forensic.Case) []string {
	var out []string
	for _, d := range c.Diagnostics {
		out = append(out, d.Code)
	}
	sort.Strings(out)
	return out
}

// 场景 1：重复页声明、重复记录 ID、记录内重复索引、未知页登记、跨层同页。
func TestNormalizationDuplicatesAndCrossLayer(t *testing.T) {
	raw, in := loadFixture(t, "dup_cross_layer.json")
	c := build(t, in)

	wantCodes := []string{
		"CROSS_LAYER_PAGE",
		"CROSS_LAYER_PAGE",
		"DUPLICATE_PAGE",
		"DUPLICATE_PAGE_INDEX",
		"DUPLICATE_RECORD_ID",
		"REDUNDANT_RECORD",
		"UNKNOWN_PAGE_AUTOREGISTERED",
	}
	if got := diagCodes(c); !reflect.DeepEqual(got, wantCodes) {
		t.Fatalf("诊断代码 = %v, 期望 %v", got, wantCodes)
	}

	// 重复页声明 P1 只保留一个页实体。
	var p1Count int
	for _, pg := range c.Pages {
		if pg.ID == "P1" {
			p1Count++
			// P1 被层 1（R1）与层 2（R1#2）记录共用 → 跨层。
			if !reflect.DeepEqual(pg.LayersSpanned, []int{1, 2}) {
				t.Fatalf("P1 层跨度 = %v", pg.LayersSpanned)
			}
		}
	}
	if p1Count != 1 {
		t.Fatalf("P1 实体数 = %d, 期望 1", p1Count)
	}

	// 未知页 PX9 被自动登记为可撤回页。
	px, ok := c.PageIndexForTest("PX9")
	if !ok {
		t.Fatal("PX9 未自动登记")
	}
	if !c.Pages[px].Withdrawable {
		t.Fatal("PX9 应为可撤回页")
	}

	// M2 的 R2 {P4,P5} 与 R4 {P5,P4} 同集合折叠，只剩 2 条记录。
	var m2 *forensic.Material
	for _, m := range c.Materials {
		if m.ID == "M2" {
			m2 = m
		}
	}
	if m2 == nil || len(m2.Records) != 2 {
		t.Fatalf("M2 记录数 = %v, 期望折叠后 2 条", m2)
	}

	// 重复记录 ID 被改写为全局唯一名。
	ids := map[string]bool{}
	for _, r := range c.Records {
		if ids[r.ID] {
			t.Fatalf("记录 ID 未唯一化: %s", r.ID)
		}
		ids[r.ID] = true
	}
	if !ids["R1#2"] {
		t.Fatalf("期望改写名 R1#2，实际 %v", ids)
	}

	// 端到端证书独立复验。
	verifyRoundTrip(t, raw, c)
}

// 场景 2：撤回只影响共享分支；三类材料分类与鲁棒集合。
func TestWithdrawalOnlyAffectsSharedBranches(t *testing.T) {
	raw, in := loadFixture(t, "withdrawal_branches.json")
	c := build(t, in)
	reps := c.AnalyzeRobustness()
	byID := map[string]*forensic.MaterialReport{}
	for _, r := range reps {
		byID[r.MaterialID] = r
	}

	frag := byID["FRAGILE"]
	if frag.Class != forensic.ClassFragile ||
		!reflect.DeepEqual(frag.SinglePointPages, []string{"SHARED"}) ||
		frag.MaxDisjointRecords != 1 || frag.SurvivesAnyLegalWithdrawal {
		t.Fatalf("FRAGILE 分类异常: %+v", frag)
	}
	if frag.RecordCount == frag.MaxDisjointRecords {
		t.Fatal("路径数与独立来源数不应被混为一谈：FRAGILE 有 2 条路径但独立来源仅 1")
	}

	il := byID["INTERLOCK"]
	if il.Class != forensic.ClassInterlocking ||
		!reflect.DeepEqual(il.SharedPages, []string{"B1", "B2"}) ||
		!il.SurvivesAnyLegalWithdrawal || il.MaxDisjointRecords != 2 {
		t.Fatalf("INTERLOCK 分类异常: %+v", il)
	}

	ind := byID["INDEP"]
	if ind.Class != forensic.ClassIndependent ||
		ind.MaxDisjointRecords != 3 || !ind.SurvivesAnyLegalWithdrawal {
		t.Fatalf("INDEP 分类异常: %+v", ind)
	}

	robust := forensic.RobustMaterials(reps)
	if !reflect.DeepEqual(robust, []string{"INDEP", "INTERLOCK"}) {
		t.Fatalf("鲁棒材料 = %v", robust)
	}

	// 撤回影响：SHARED 只杀掉引用它的 FRAGILE 分支，其他材料原样存活。
	var shared *forensic.WithdrawalImpact
	for _, imp := range c.WithdrawalImpacts() {
		if imp.PageID == "SHARED" {
			shared = imp
		}
	}
	if shared == nil {
		t.Fatal("缺少 SHARED 撤回影响")
	}
	if !reflect.DeepEqual(shared.KilledMaterials, []string{"FRAGILE"}) {
		t.Fatalf("SHARED 杀死材料 = %v", shared.KilledMaterials)
	}
	if len(shared.InvalidatedRecords) != 2 {
		t.Fatalf("SHARED 失效记录数 = %d, 期望 2", len(shared.InvalidatedRecords))
	}

	// LOCK 不可撤回：不得出现在合法撤回枚举里。
	for _, imp := range c.WithdrawalImpacts() {
		if imp.PageID == "LOCK" {
			t.Fatal("不可撤回页 LOCK 不应有撤回影响条目")
		}
	}

	verifyRoundTrip(t, raw, c)
}

// 场景 3：多组最优解同时达到容量约束；容量超限判定。
func TestCapacityTiesAndInfeasibleCapacity(t *testing.T) {
	raw, in := loadFixture(t, "capacity_tie.json")
	c := build(t, in)
	res := c.Solve()
	if res.OptimalSize != 3 || !res.WithinCapacity {
		t.Fatalf("最优值=%d within=%v", res.OptimalSize, res.WithinCapacity)
	}
	want := [][]string{
		{"A1", "B1", "X"},
		{"A1", "B2", "X"},
		{"A2", "B2", "X"},
	}
	var got [][]string
	for _, m := range res.Optima {
		got = append(got, c.MaskIDs(m))
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("最优集 = %v, 期望 %v", got, want)
	}

	// 同一案例把容量压到 K* 以下：可行但不满足容量约束。
	in.Capacity = 2
	c2 := build(t, in)
	res2 := c2.Solve()
	if res2.WithinCapacity || res2.OptimalSize != 3 {
		t.Fatalf("容量 2 应超限，实际 within=%v opt=%d", res2.WithinCapacity, res2.OptimalSize)
	}

	verifyRoundTrip(t, raw, c)
}

// 场景 4：规模夹具的局部页变化只触发闭包重查，且计数可被独立核对。
func TestScaleIncrementalRecheckScope(t *testing.T) {
	raw, in := loadFixture(t, "scale_recheck.json")
	c := build(t, in)
	if len(c.Pages) < forensic.EnumSubsetLimit+1 {
		t.Fatalf("规模夹具页数 %d 未越过穷举阈值 %d", len(c.Pages), forensic.EnumSubsetLimit)
	}

	// 先确认求解器结论与证书（应走 PACKING_FORCING + 强迫链）。
	solve := c.Solve()
	if solve.OptimalSize != 13 {
		t.Fatalf("最优常驻页数 = %d, 期望 13", solve.OptimalSize)
	}
	reps := c.AnalyzeRobustness()
	impacts := c.WithdrawalImpacts()
	cert, err := c.BuildCertificate(raw, solve, reps, impacts)
	if err != nil {
		t.Fatal(err)
	}
	if cert.ProofKind != "FORCING_RESIDUAL" || cert.Residual == nil {
		t.Fatalf("期望强迫-残差穷举证书，实际 kind=%s residual=%v", cert.ProofKind, cert.Residual)
	}
	if !reflect.DeepEqual(cert.Residual.FreePages, []string{"S1", "S2", "S3", "S4", "Q1", "Q2"}) {
		t.Fatalf("残差自由页 = %v", cert.Residual.FreePages)
	}
	verifyRoundTrip(t, raw, c)

	// 引擎基线：全部页常驻，全部记录存活。
	eng := forensic.NewEngine(c)
	baselineEvals := eng.TotalRecordEvaluations
	if baselineEvals != len(c.Records) {
		t.Fatalf("基线评估数 = %d", baselineEvals)
	}

	// 撤回只被 SR1/SR2 引用的 S1：实际重查范围 = 2 条记录、1 个材料。
	rep, err := eng.Apply(forensic.PageChange{PageID: "S1", Kind: forensic.ChangeWithdraw})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rep.RecheckedRecords, []string{"SR1", "SR2"}) {
		t.Fatalf("重查记录 = %v", rep.RecheckedRecords)
	}
	if !reflect.DeepEqual(rep.RecheckedMaterials, []string{"SHARE"}) {
		t.Fatalf("重查材料 = %v", rep.RecheckedMaterials)
	}
	if rep.CachedRecords != len(c.Records)-2 || rep.CachedMaterials != len(c.Materials)-1 {
		t.Fatalf("缓存计数异常: %+v", rep)
	}
	if rep.RecheckRecordRatio >= 1.0 {
		t.Fatalf("局部变化不应全量重查，比例 = %f", rep.RecheckRecordRatio)
	}
	if !rep.StillFeasible {
		t.Fatal("撤回 S1 后 SHARE 仍有 SR3/SR4，整体应仍可行")
	}

	// 幂等重复撤回：零重查。
	rep2, err := eng.Apply(forensic.PageChange{PageID: "S1", Kind: forensic.ChangeWithdraw})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep2.RecheckedRecords) != 0 || rep2.CachedRecords != len(c.Records) {
		t.Fatalf("幂等变化应零重查: %+v", rep2)
	}

	// 恢复 S1：同样只重查闭包，且结论回到全存活。
	rep3, err := eng.Apply(forensic.PageChange{PageID: "S1", Kind: forensic.ChangeRestore})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep3.RecheckedRecords) != 2 || !rep3.StillFeasible {
		t.Fatalf("恢复后重查范围/可行性异常: %+v", rep3)
	}

	// 不可撤回页 Q2：撤回必须被拒绝且无任何重查发生。
	before := eng.TotalRecordEvaluations
	if _, err := eng.Apply(forensic.PageChange{PageID: "Q2", Kind: forensic.ChangeWithdraw}); err == nil {
		t.Fatal("撤回不可撤回页 Q2 应当报错")
	}
	if eng.TotalRecordEvaluations != before {
		t.Fatal("非法撤回不应触发任何重查")
	}

	// 撤回未被任何记录引用的 U1：候选范围为空，全部走缓存，可行性不变。
	rep4, err := eng.Apply(forensic.PageChange{PageID: "U1", Kind: forensic.ChangeWithdraw})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep4.TouchedRecords) != 0 || len(rep4.RecheckedRecords) != 0 ||
		rep4.CachedRecords != len(c.Records) || !rep4.StillFeasible {
		t.Fatalf("孤立页撤回应零候选重查: %+v", rep4)
	}

	// 撤回共享页 Q1：影响 SR2、SR3 两条不同记录，材料仍由 SR1/SR4 支撑。
	rep5, err := eng.Apply(forensic.PageChange{PageID: "Q1", Kind: forensic.ChangeWithdraw})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(rep5.RecheckedRecords)
	if !reflect.DeepEqual(rep5.RecheckedRecords, []string{"SR2", "SR3"}) || !rep5.StillFeasible {
		t.Fatalf("Q1 撤回影响范围异常: %+v", rep5)
	}
}

// 场景 5：证明类型阈值边界（小页空间走 ENUMERATION，越过阈值走 FORCING_RESIDUAL），
// 并在合成小案例上核对求解器与朴素穷举完全一致。
func TestEnumerationBoundaryAndBruteForceAgreement(t *testing.T) {
	restore := forensic.SetEnumSubsetLimitForTest(10)
	defer restore()

	mk := func(nPages int) *forensic.Input {
		in := &forensic.Input{CaseID: "boundary"}
		for i := 0; i < nPages; i++ {
			t := true
			in.Pages = append(in.Pages, forensic.InputPage{
				ID:           pageName(i),
				Layer:        i%3 + 1,
				Withdrawable: &t,
			})
		}
		// 每条记录两页，材料交替，制造共享与分支。
		for i := 0; i+1 < nPages; i += 2 {
			in.Records = append(in.Records, forensic.InputRecord{
				ID:       "R" + itoa(i),
				Layer:    i%3 + 1,
				Material: "M" + itoa(i/4),
				Pages:    []string{pageName(i), pageName(i + 1)},
			})
		}
		return in
	}

	// 大页空间但带强迫前缀的案例：8 个单记录材料 + 1 个双记录残差材料。
	mkForced := func() *forensic.Input {
		in := &forensic.Input{CaseID: "boundary-forced"}
		for i := 0; i < 12; i++ {
			t := true
			in.Pages = append(in.Pages, forensic.InputPage{
				ID: pageName(i), Layer: i%3 + 1, Withdrawable: &t,
			})
		}
		for i := 0; i < 8; i++ {
			in.Records = append(in.Records, forensic.InputRecord{
				ID: "F" + itoa(i), Layer: i%3 + 1,
				Material: "FM" + itoa(i),
				Pages:    []string{pageName(i)},
			})
		}
		in.Records = append(in.Records,
			forensic.InputRecord{ID: "X1", Layer: 1, Material: "RM", Pages: []string{pageName(8), pageName(9)}},
			forensic.InputRecord{ID: "X2", Layer: 2, Material: "RM", Pages: []string{pageName(10), pageName(11)}},
		)
		return in
	}

	cases := []struct {
		name     string
		in       func() *forensic.Input
		wantKind string
	}{
		{"enumeration", func() *forensic.Input { return mk(10) }, "ENUMERATION"},
		{"forcing-residual", mkForced, "FORCING_RESIDUAL"},
	}
	for _, tc := range cases {
		in := tc.in()
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		c := build(t, in)
		solve := c.Solve()
		cert, err := c.BuildCertificate(raw, solve, c.AnalyzeRobustness(), c.WithdrawalImpacts())
		if err != nil {
			t.Fatal(err)
		}
		if cert.ProofKind != tc.wantKind {
			t.Fatalf("%s: 证明类型 = %s, 期望 %s", tc.name, cert.ProofKind, tc.wantKind)
		}
		vr, err := certverify.Verify(raw, mustMarshal(t, cert))
		if err != nil {
			t.Fatal(err)
		}
		if !vr.OK {
			t.Fatalf("%s: 独立复验失败: %v", tc.name, vr.Failures)
		}

		// 与朴素穷举逐子集比对最优值与最优集族。
		bruteMin, bruteSets := bruteForce(c)
		if bruteMin != solve.OptimalSize {
			t.Fatalf("%s: 求解器最优值 %d != 穷举 %d", tc.name, solve.OptimalSize, bruteMin)
		}
		var solverSets [][]string
		for _, m := range solve.Optima {
			solverSets = append(solverSets, c.MaskIDs(m))
		}
		if !reflect.DeepEqual(solverSets, bruteSets) {
			t.Fatalf("%s: 最优集族不一致\n求解器=%v\n穷举=%v", tc.name, solverSets, bruteSets)
		}
	}
}

// 无强迫结构且残差自由页超过阈值：必须诚实退化为 PACKING_PARTIAL 并声明不完备。
func TestPackingPartialIsHonest(t *testing.T) {
	restore := forensic.SetEnumSubsetLimitForTest(5)
	defer restore()

	in := &forensic.Input{CaseID: "partial"}
	wd := true
	// 单个材料、两条互不相同的多页记录，自由页 8 个 > 阈值，且无单记录材料。
	for _, id := range []string{"A", "B", "C", "D", "E", "F", "G", "H"} {
		in.Pages = append(in.Pages, forensic.InputPage{ID: id, Layer: 1, Withdrawable: &wd})
	}
	in.Records = []forensic.InputRecord{
		{ID: "X1", Layer: 1, Material: "M", Pages: []string{"A", "B", "C", "D"}},
		{ID: "X2", Layer: 2, Material: "M", Pages: []string{"E", "F", "G", "H"}},
	}
	raw, _ := json.Marshal(in)
	c := build(t, in)
	solve := c.Solve()
	cert, err := c.BuildCertificate(raw, solve, c.AnalyzeRobustness(), c.WithdrawalImpacts())
	if err != nil {
		t.Fatal(err)
	}
	if cert.ProofKind != "PACKING_PARTIAL" {
		t.Fatalf("期望 PACKING_PARTIAL，实际 %s", cert.ProofKind)
	}
	if cert.OptimaComplete {
		t.Fatal("PACKING_PARTIAL 不得声明 optima_complete=true")
	}
	vr, err := certverify.Verify(raw, mustMarshal(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	if !vr.OK {
		t.Fatalf("部分证明复验失败（应被接受为诚实的非完备证明）: %v", vr.Failures)
	}
}

// 纯强迫结构：ForcingCertificate 与求解器给出同一唯一最优集。
func TestForcingCertificateUniqueOptimum(t *testing.T) {
	in := &forensic.Input{CaseID: "forced", Capacity: 0,
		Pages: []forensic.InputPage{
			{ID: "X", Layer: 1, Withdrawable: ptr(true)},
			{ID: "Y", Layer: 2, Withdrawable: ptr(true)},
			{ID: "Z", Layer: 3, Withdrawable: ptr(false)},
		},
		Records: []forensic.InputRecord{
			{ID: "R1", Layer: 1, Material: "M1", Pages: []string{"X", "Y"}},
			{ID: "R2", Layer: 2, Material: "M2", Pages: []string{"Y", "Z"}},
			{ID: "R3", Layer: 3, Material: "M3", Pages: []string{"Z"}},
		},
	}
	raw, _ := json.Marshal(in)
	c := build(t, in)
	steps := c.ForcingCertificate()
	if steps == nil || len(steps) != 3 {
		t.Fatalf("强迫链 = %v", steps)
	}
	solve := c.Solve()
	if solve.OptimalSize != 3 || len(solve.Optima) != 1 {
		t.Fatalf("强迫结构应唯一最优，实际 size=%d n=%d", solve.OptimalSize, len(solve.Optima))
	}
	cert, err := c.BuildCertificate(raw, solve, c.AnalyzeRobustness(), c.WithdrawalImpacts())
	if err != nil {
		t.Fatal(err)
	}
	vr, err := certverify.Verify(raw, mustMarshal(t, cert))
	if err != nil || !vr.OK {
		t.Fatalf("强迫证书复验失败: %v %v", err, vr)
	}
}

// 篡改检测：手工破坏证书后独立验证器必须拒绝。
func TestCertificateTamperDetection(t *testing.T) {
	_, in := loadFixture(t, "capacity_tie.json")
	raw, _ := os.ReadFile(filepath.Join("..", "testdata", "capacity_tie.json"))
	c := build(t, in)
	solve := c.Solve()
	cert, err := c.BuildCertificate(raw, solve, c.AnalyzeRobustness(), c.WithdrawalImpacts())
	if err != nil {
		t.Fatal(err)
	}
	cert.OptimalSize = cert.OptimalSize - 1
	vr, err := certverify.Verify(raw, mustMarshal(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	if vr.OK {
		t.Fatal("被篡改的证书竟通过复验")
	}
	if len(vr.Failures) == 0 || !strings.Contains(vr.Failures[0], "FAIL") {
		t.Fatalf("复验失败信息异常: %v", vr.Failures)
	}
}

// ---- 辅助 ----

func verifyRoundTrip(t *testing.T, raw []byte, c *forensic.Case) {
	t.Helper()
	solve := c.Solve()
	cert, err := c.BuildCertificate(raw, solve, c.AnalyzeRobustness(), c.WithdrawalImpacts())
	if err != nil {
		t.Fatal(err)
	}
	vr, err := certverify.Verify(raw, mustMarshal(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	if !vr.OK {
		t.Fatalf("独立复验失败: %v", vr.Failures)
	}
}

func bruteForce(c *forensic.Case) (int, [][]string) {
	n := len(c.Pages)
	best := n + 1
	var sets [][]string
	for mask := 0; mask < 1<<n; mask++ {
		var ids []string
		var indices []int
		for bit := 0; bit < n; bit++ {
			if mask&(1<<bit) != 0 {
				indices = append(indices, bit)
				ids = append(ids, c.Pages[bit].ID)
			}
		}
		if c.FeasibleByIndices(indices) {
			if len(ids) < best {
				best = len(ids)
				sets = nil
			}
			if len(ids) == best {
				sets = append(sets, ids)
			}
		}
	}
	sort.Slice(sets, func(i, j int) bool {
		a, b := sets[i], sets[j]
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				ra, _ := c.PageIndexForTest(a[k])
				rb, _ := c.PageIndexForTest(b[k])
				return ra < rb // 与求解器一致，按页编号而非字典序
			}
		}
		return len(a) < len(b)
	})
	return best, sets
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ptr[T any](v T) *T { return &v }

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func pageName(i int) string {
	return "P" + itoa(i)
}
