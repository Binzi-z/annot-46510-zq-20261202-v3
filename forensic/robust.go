package forensic

import "sort"

// 鲁棒性分类：
//
//	FRAGILE     存在一个（合法可撤回的）公共页出现在该材料的全部记录中——
//	            撤回该页即抹除全部恢复路径，路径数量再多也不提供来源独立性。
//	INTERLOCKING 不存在单点致命页，但记录之间仍有共享页；任意单页撤回都有记录幸存，
//	            幸存记录与其他记录来源并不完全独立。
//	INDEPENDENT 记录两两页不相交（最大不相交打包数 = 记录数），路径数量与
//	            底层来源独立性同时成立。
const (
	ClassFragile      = "FRAGILE"
	ClassInterlocking = "INTERLOCKING"
	ClassIndependent  = "INDEPENDENT"
)

// MaterialReport 是单个封存材料的验真分析结果。
type MaterialReport struct {
	MaterialID       string   `json:"material_id"`
	RecordCount      int      `json:"record_count"`       // 规范化后的恢复路径数量
	SharedPages      []string `json:"shared_pages"`       // 被 >=2 条记录共用的页
	SinglePointPages []string `json:"single_point_pages"` // 出现在全部记录中的合法可撤回页（致命单点）
	// FatalWithdrawals 是使该材料丧失验真能力的合法撤回页 ID（即 SinglePointPages）。
	FatalWithdrawals []string `json:"fatal_withdrawals"`
	// MaxDisjointRecords 是两两页不相交记录的最大数量（精确 DFS 打包）。
	MaxDisjointRecords int `json:"max_disjoint_records"`
	// DisjointWitness 给出达到 MaxDisjointRecords 的记录 ID 见证。
	DisjointWitness []string `json:"disjoint_witness"`
	Class           string   `json:"class"`
	// SurvivesAnyLegalWithdrawal 等价于 FatalWithdrawals 为空。
	SurvivesAnyLegalWithdrawal bool `json:"survives_any_legal_withdrawal"`
}

// WithdrawalImpact 描述一次单页合法撤回的全局影响范围。
type WithdrawalImpact struct {
	PageID             string   `json:"page_id"`
	Layer              int      `json:"layer"`
	LayersSpanned      []int    `json:"layers_spanned"`
	InvalidatedRecords []string `json:"invalidated_records"` // 引用该页的全部记录
	AffectedMaterials  []string `json:"affected_materials"`  // 这些记录所属材料（去重）
	KilledMaterials    []string `json:"killed_materials"`    // 撤回后无任何存活记录的材料
}

// maxDisjointDFS 对单材料精确求解最大两两不相交记录打包。
// 材料记录数在合成夹具中规模很小，穷举 DFS 足够，并返回达到最优值的见证。
func (c *Case) maxDisjointDFS(mi int) (int, []int) {
	recs := c.Materials[mi].Records
	bestN := 0
	var bestPick []int
	used := newBitset(len(c.Pages))
	var pick []int

	var dfs func(start int)
	dfs = func(start int) {
		if len(pick) > bestN {
			bestN = len(pick)
			bestPick = append([]int(nil), pick...)
		}
		for k := start; k < len(recs); k++ {
			ri := recs[k]
			if c.Records[ri].Pages.intersects(used) {
				continue
			}
			for _, pi := range c.Records[ri].Pages.members() {
				used.set(pi)
			}
			pick = append(pick, ri)
			dfs(k + 1)
			pick = pick[:len(pick)-1]
			for _, pi := range c.Records[ri].Pages.members() {
				used.clear(pi)
			}
		}
	}
	dfs(0)
	return bestN, bestPick
}

// AnalyzeRobustness 对每个材料执行单页撤回鲁棒性与来源独立性分析。
func (c *Case) AnalyzeRobustness() []*MaterialReport {
	out := make([]*MaterialReport, 0, len(c.Materials))
	for _, mat := range c.Materials {
		rep := &MaterialReport{MaterialID: mat.ID, RecordCount: len(mat.Records)}

		// 页出现次数。
		freq := map[int]int{}
		for _, ri := range mat.Records {
			for _, pi := range c.Records[ri].Pages.members() {
				freq[pi]++
			}
		}
		var shared, singlePoints []int
		for pi, n := range freq {
			if n >= 2 {
				shared = append(shared, pi)
			}
			if n == len(mat.Records) && c.Pages[pi].Withdrawable {
				singlePoints = append(singlePoints, pi)
			}
		}
		sort.Ints(shared)
		sort.Ints(singlePoints)
		rep.SharedPages = c.MaskIDs(maskFromIndices(shared, len(c.Pages)))
		rep.SinglePointPages = c.MaskIDs(maskFromIndices(singlePoints, len(c.Pages)))
		rep.FatalWithdrawals = append([]string{}, rep.SinglePointPages...)
		rep.SurvivesAnyLegalWithdrawal = len(singlePoints) == 0

		n, witness := c.maxDisjointDFS(mat.Index)
		rep.MaxDisjointRecords = n
		rep.DisjointWitness = make([]string, 0, len(witness))
		for _, ri := range witness {
			rep.DisjointWitness = append(rep.DisjointWitness, c.Records[ri].ID)
		}
		sort.Strings(rep.DisjointWitness)

		switch {
		case len(singlePoints) > 0:
			rep.Class = ClassFragile
		case n == len(mat.Records):
			rep.Class = ClassIndependent
		default:
			rep.Class = ClassInterlocking
		}
		out = append(out, rep)
	}
	return out
}

// WithdrawalImpacts 枚举每个合法可撤回页被单点撤回时的实际影响。
// 撤回只使“引用该页”的记录失效——不引用该页的分支原样存活，
// 这正是“撤回只影响共享分支”的可检查表述。
func (c *Case) WithdrawalImpacts() []*WithdrawalImpact {
	var out []*WithdrawalImpact
	for _, pg := range c.Pages {
		if !pg.Withdrawable {
			continue
		}
		imp := &WithdrawalImpact{
			PageID:        pg.ID,
			Layer:         pg.Layer,
			LayersSpanned: append([]int{}, pg.LayersSpanned...),
		}
		if imp.LayersSpanned == nil {
			imp.LayersSpanned = []int{}
		}
		matSeen := map[int]bool{}
		matKilled := map[int]bool{}
		imp.InvalidatedRecords = []string{}
		// 先收集失效记录与受影响材料。
		for _, ri := range pg.ReferencingRecords {
			rec := c.Records[ri]
			imp.InvalidatedRecords = append(imp.InvalidatedRecords, rec.ID)
			matSeen[rec.Material] = true
		}
		// 判定每个受影响材料是否还留有不依赖本页的存活记录。
		for mi := range matSeen {
			survives := false
			for _, ri := range c.Materials[mi].Records {
				if !c.Records[ri].Pages.get(pg.Index) {
					survives = true
					break
				}
			}
			if !survives {
				matKilled[mi] = true
			}
		}
		mats := []string{}
		for mi := range matSeen {
			mats = append(mats, c.Materials[mi].ID)
		}
		sort.Strings(mats)
		imp.AffectedMaterials = mats
		killed := []string{}
		for mi := range matKilled {
			killed = append(killed, c.Materials[mi].ID)
		}
		sort.Strings(killed)
		imp.KilledMaterials = killed
		sort.Strings(imp.InvalidatedRecords)
		out = append(out, imp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PageID < out[j].PageID })
	return out
}

// RobustMaterials 返回在任何单页合法撤回后仍可验真的材料 ID（升序）。
func RobustMaterials(reps []*MaterialReport) []string {
	out := []string{}
	for _, r := range reps {
		if r.SurvivesAnyLegalWithdrawal {
			out = append(out, r.MaterialID)
		}
	}
	sort.Strings(out)
	return out
}

func maskFromIndices(idx []int, n int) bitset {
	m := newBitset(n)
	for _, i := range idx {
		m.set(i)
	}
	return m
}
