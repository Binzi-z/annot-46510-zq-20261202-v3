package forensic

import "sort"

// MaxEnumeratedOptima 限制同时输出的最优解数量；超过后停止收集但继续证明最优值。
const MaxEnumeratedOptima = 10000

// SolveResult 是最小常驻页集问题的精确求解结果。
type SolveResult struct {
	OptimalSize     int      // K*：最小常驻页数
	Optima          []bitset // 全部（或达到上限后的前缀）最优常驻集，确定性顺序
	OptimaTruncated bool     // 是否因达到 MaxEnumeratedOptima 而截断
	Feasible        bool
	Capacity        int   // 输入容量约束；<=0 表示无约束
	WithinCapacity  bool  // 无约束时恒等于 Feasible
	BranchNodes     int   // 分支定界实际访问的结点数
	PackingBound    int   // 根结点不相交记录打包下界（贪心见证，可独立验证）
	PackingWitness  []int // 构成打包见证的记录下标（两两页不相交）
}

// greedyPacking 构造两两页不相交、且每个材料至多贡献一条的记录集合作为最优值下界。
//
// 选择规则完全确定：每轮在剩余材料的可选记录中选页数最少者（并列取记录下标最小），
// 然后剔除该材料以及与选中记录共享任何页的记录。见证中每条记录都需要至少一个
// 互不相同的常驻页，故 K* >= len(witness)。
func (c *Case) greedyPacking() (int, []int) {
	nPages := len(c.Pages)
	usedPages := newBitset(nPages)
	remainingMats := map[int]bool{}
	for mi := range c.Materials {
		remainingMats[mi] = true
	}
	var witness []int
	for len(remainingMats) > 0 {
		bestRec, bestSize := -1, 0
		bestMat := -1
		for mi := range remainingMats {
			for _, ri := range c.Materials[mi].Records {
				rec := c.Records[ri]
				if rec.Pages.intersects(usedPages) {
					continue
				}
				sz := rec.Pages.count()
				if bestRec == -1 || sz < bestSize || (sz == bestSize && ri < bestRec) {
					bestRec, bestSize, bestMat = ri, sz, mi
				}
			}
		}
		if bestRec == -1 {
			break // 剩余材料无法再贡献不相交记录
		}
		witness = append(witness, bestRec)
		for _, pi := range c.Records[bestRec].Pages.members() {
			usedPages.set(pi)
		}
		delete(remainingMats, bestMat)
	}
	sort.Ints(witness)
	return len(witness), witness
}

// greedyUpper 用贪心集合覆盖给出可行上界：每轮加入使最多新材料被覆盖的页；
// 若所有候选页即时增益都为 0（记录需要成组页才能激活），则按最小下标加入一页，
// 保证有限步内收敛——全部页常驻时任意记录都存活，可行性是确定的。
func (c *Case) greedyUpper() (int, bitset) {
	nPages := len(c.Pages)
	resident := newBitset(nPages)
	covered := make([]bool, len(c.Materials))
	nCovered := 0
	for nCovered < len(c.Materials) {
		bestPage, bestGain := -1, 0
		for pi := range c.Pages {
			if resident.get(pi) {
				continue
			}
			trial := resident.clone()
			trial.set(pi)
			gain := 0
			for mi := range c.Materials {
				if !covered[mi] && c.materialCovered(mi, trial) {
					gain++
				}
			}
			switch {
			case gain > bestGain:
				bestPage, bestGain = pi, gain
			case gain == bestGain && (bestPage == -1 || pi < bestPage):
				// 增益并列（含全 0）时取最小下标，保证确定性与推进性。
				bestPage, bestGain = pi, gain
			}
		}
		if bestPage == -1 {
			return -1, resident
		}
		resident.set(bestPage)
		for mi := range c.Materials {
			if !covered[mi] && c.materialCovered(mi, resident) {
				covered[mi] = true
				nCovered++
			}
		}
	}
	return resident.count(), resident
}

// Solve 精确求解最小常驻页集，并枚举全部最优解。
func (c *Case) Solve() *SolveResult {
	res := &SolveResult{Capacity: c.Capacity}
	res.PackingBound, res.PackingWitness = c.greedyPacking()

	upper, feasible0 := c.greedyUpper()
	if upper < 0 || !c.IsFeasible(feasible0) {
		res.Feasible = false
		res.WithinCapacity = false
		return res
	}
	res.Feasible = true

	n := len(c.Pages)
	var optima []bitset
	best := upper

	var dfs func(chosen bitset, openMaterials []int)
	dfs = func(chosen bitset, openMaterials []int) {
		res.BranchNodes++

		// 安全剪枝：任何扩展都不会比 chosen 更省页；严格超界时不可能再产生最优解。
		// 注意：这里不能用跨材料“不相交残差打包”作增量下界——不同材料的残差集
		// 允许共用同一页（一页同时救活多条材料路径），那种界会高估所需页数并错误剪枝。
		if chosen.count() > best {
			return
		}

		// 收敛 open 列表：已被 chosen 覆盖的材料移出；同时选存活候选最少的材料分支。
		var open []int
		target, targetLiveCount := -1, 0
		var targetLive []int
		for _, mi := range openMaterials {
			var live []int
			covered := false
			for _, ri := range c.Materials[mi].Records {
				if c.Records[ri].Pages.subsetOf(chosen) {
					covered = true
					break
				}
				live = append(live, ri)
			}
			if covered {
				continue
			}
			open = append(open, mi)
			if target == -1 || len(live) < targetLiveCount {
				target, targetLiveCount, targetLive = mi, len(live), live
			}
		}

		if target == -1 {
			k := chosen.count()
			if k < best {
				best = k
				optima = optima[:0]
			}
			if k == best && len(optima) < MaxEnumeratedOptima {
				optima = append(optima, chosen.clone())
			}
			return
		}

		// 分支按记录页数升序、记录下标升序，保证枚举顺序确定。
		sort.Slice(targetLive, func(i, j int) bool {
			si := c.Records[targetLive[i]].Pages.count()
			sj := c.Records[targetLive[j]].Pages.count()
			if si != sj {
				return si < sj
			}
			return targetLive[i] < targetLive[j]
		})
		for _, ri := range targetLive {
			nxt := chosen.clone()
			for _, pi := range c.Records[ri].Pages.members() {
				nxt.set(pi)
			}
			if nxt.count() > best {
				continue
			}
			dfs(nxt, open)
		}
	}

	allMats := make([]int, len(c.Materials))
	for i := range c.Materials {
		allMats[i] = i
	}
	dfs(newBitset(n), allMats)

	res.OptimalSize = best
	res.OptimaTruncated = len(optima) >= MaxEnumeratedOptima
	// 不同分支路径可能收敛到同一常驻集（后选记录的页恰好覆盖早先材料），
	// 按规范化位向量键去重，保证每个最优集只出现一次。
	seen := map[string]bool{}
	var dedup []bitset
	for _, m := range optima {
		key := bitsetKey(m)
		if seen[key] {
			continue
		}
		seen[key] = true
		dedup = append(dedup, m)
	}
	optima = dedup
	sort.Slice(optima, func(i, j int) bool {
		a, b := optima[i].members(), optima[j].members()
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return len(a) < len(b)
	})
	res.Optima = optima
	if c.Capacity > 0 {
		res.WithinCapacity = best <= c.Capacity
	} else {
		res.WithinCapacity = res.Feasible
	}
	return res
}

// ForcingStep 是“强迫链”证书的一步：一个仅含单条存活记录的材料及其强迫常驻的页。
type ForcingStep struct {
	Material    string   `json:"material"`
	Record      string   `json:"record"`
	ForcedPages []string `json:"forced_pages"`
	Reason      string   `json:"reason"`
}

// ForcingCertificate 在全部材料都只有单条记录时给出线性强迫证明。
// 返回 nil 表示该案例不满足纯强迫结构（求解器仍以分支定界结果为准）。
// 验证器重放整条链即可独立推出全部被强迫的页，并核对其与最优集一致。
func (c *Case) ForcingCertificate() []ForcingStep {
	resident := newBitset(len(c.Pages))
	remaining := map[int]bool{}
	for mi := range c.Materials {
		if len(c.Materials[mi].Records) != 1 {
			return nil
		}
		remaining[mi] = true
	}
	var steps []ForcingStep
	for len(remaining) > 0 {
		pick := -1
		for mi := range remaining {
			if pick == -1 || mi < pick {
				pick = mi
			}
		}
		mi := pick
		ri := c.Materials[mi].Records[0]
		rec := c.Records[ri]
		var fresh []string
		for _, pi := range rec.Pages.members() {
			if !resident.get(pi) {
				fresh = append(fresh, c.Pages[pi].ID)
				resident.set(pi)
			}
		}
		steps = append(steps, ForcingStep{
			Material:    c.Materials[mi].ID,
			Record:      rec.ID,
			ForcedPages: fresh,
			Reason:      "材料仅有一条校验记录，其全部页必须常驻",
		})
		delete(remaining, mi)
	}
	return steps
}
