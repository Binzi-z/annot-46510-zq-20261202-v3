package forensic

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
)

// EnumSubsetLimit 是子集穷举证书的页空间上限。
// 页空间不超过该值时输出可逐子集重放的哈希链证书；否则改用打包/强迫证书。
const EnumSubsetLimit = 24

// enumSubsetLimit 是实际生效的阈值；测试可经 SetEnumSubsetLimitForTest 临时调小。
var enumSubsetLimit = EnumSubsetLimit

// OptimumEntry 是一个最优常驻集及其逐材料可行性见证。
type OptimumEntry struct {
	ResidentPages []string             `json:"resident_pages"` // 升序页 ID
	Size          int                  `json:"size"`
	Witness       []FeasibilityWitness `json:"witness"` // 每个材料一条
}

// FeasibilityWitness 指明材料由哪条记录、在哪些页全部常驻的条件下恢复。
type FeasibilityWitness struct {
	Material    string   `json:"material"`
	Record      string   `json:"record"`
	RecordPages []string `json:"record_pages"`
}

// EnumerationProof 是全页空间子集穷举型最优性证书。
//
// 验证器按字典序独立枚举同一页空间的全部 2^n 子集，对每个子集独立判定可行性，
// 按同一哈希链接规则复算 root_hash，即可独立确认：
//   - 不存在比 optimal_size 更小的可行集（最优性）；
//   - claimed_optima 与全部最小可行集完全一致（完备性，无遗漏、无多余）。
type EnumerationProof struct {
	PageCount      int      `json:"page_count"`
	SubsetCount    int      `json:"subset_count"`
	RootHash       string   `json:"root_hash"`
	ChainAlgorithm string   `json:"chain_algorithm"`
	Ordering       string   `json:"ordering"`
	MinFeasible    []string `json:"min_feasible_subsets"` // 穷举中出现的最小可行集哈希前缀（辅助定位）
}

// ResidualEnumerationProof 是“强迫前缀 + 残差穷举”型证书。
//
// 单记录材料的全部页被强迫常驻（任何可行集都必须包含它们）；
// 其余材料只涉及少量自由页，对自由页做完整子集穷举。
// 验证器独立推出同一强迫集与同一自由页空间后重放哈希链，
// 最优性 = len(forced_pages) + residual_min_size，仍然是严密结论而非界。
type ResidualEnumerationProof struct {
	ForcedPages       []string      `json:"forced_pages"`
	ForcedMaterials   []string      `json:"forced_materials"`
	ForcingSteps      []ForcingStep `json:"forcing_steps"`
	ResidualMaterials []string      `json:"residual_materials"`
	FreePages         []string      `json:"free_pages"`
	SubsetCount       int           `json:"subset_count"`
	ResidualMinSize   int           `json:"residual_min_size"`
	RootHash          string        `json:"root_hash"`
	ChainAlgorithm    string        `json:"chain_algorithm"`
	Ordering          string        `json:"ordering"`
}

// PackingProof 是不相交记录打包下界证书，作为独立交叉检查随所有证书附带。
type PackingProof struct {
	Bound          int      `json:"bound"`
	WitnessRecords []string `json:"witness_records"`
	WitnessPages   []string `json:"witness_pages"` // 见证记录涉及的全部页（去重升序）
	Note           string   `json:"note"`
	// Airtight 表示该下界恰好等于最优值，单独即可证明最优性；
	// false 时仅为下界，真正的最优性由穷举/强迫-残差证书承担。
	Airtight bool `json:"airtight"`
}

// Certificate 是可离线独立检查的完整验收证书。
type Certificate struct {
	SchemaVersion string `json:"schema_version"`
	CaseID        string `json:"case_id"`
	InputDigest   string `json:"input_digest"`

	OptimalSize    int            `json:"optimal_size"`
	Capacity       int            `json:"capacity"`
	WithinCapacity bool           `json:"within_capacity"`
	ClaimedOptima  []OptimumEntry `json:"claimed_optima"`
	OptimaComplete bool           `json:"optima_complete"` // 是否为全部最优解（未截断且证明完备）

	Enumeration *EnumerationProof         `json:"enumeration_proof,omitempty"`
	Residual    *ResidualEnumerationProof `json:"residual_proof,omitempty"`
	Packing     *PackingProof             `json:"packing_proof,omitempty"`
	ProofKind   string                    `json:"proof_kind"` // ENUMERATION | FORCING_RESIDUAL | PACKING_PARTIAL

	// 鲁棒性断言与撤回影响，验证器按页引用关系独立复算。
	MaterialReports   []*MaterialReport   `json:"material_reports"`
	RobustMaterials   []string            `json:"robust_materials"`
	WithdrawalImpacts []*WithdrawalImpact `json:"withdrawal_impacts"`

	Diagnostics []Diagnostic `json:"diagnostics"`
}

// BuildCertificate 依据求解与分析结果组装证书。
func (c *Case) BuildCertificate(rawInput []byte, solve *SolveResult, reps []*MaterialReport, impacts []*WithdrawalImpact) (*Certificate, error) {
	digest, err := InputDigest(rawInput)
	if err != nil {
		return nil, err
	}
	cert := &Certificate{
		SchemaVersion:     "forensic-cert-v1",
		CaseID:            c.ID,
		InputDigest:       digest,
		OptimalSize:       solve.OptimalSize,
		Capacity:          c.Capacity,
		WithinCapacity:    solve.WithinCapacity,
		OptimaComplete:    !solve.OptimaTruncated,
		MaterialReports:   reps,
		RobustMaterials:   RobustMaterials(reps),
		WithdrawalImpacts: impacts,
		Diagnostics:       c.Diagnostics,
	}

	for _, m := range solve.Optima {
		cert.ClaimedOptima = append(cert.ClaimedOptima, c.optimumEntry(m))
	}

	// 打包见证在所有证明中都附带，作为独立下界交叉检查。
	pack := &PackingProof{
		Bound:    solve.PackingBound,
		Note:     "见证记录两两页不相交且每材料至多一条，故任意可行常驻集至少需要 bound 个页",
		Airtight: solve.PackingBound == solve.OptimalSize,
	}
	usedPages := map[int]bool{}
	for _, ri := range solve.PackingWitness {
		pack.WitnessRecords = append(pack.WitnessRecords, c.Records[ri].ID)
		for _, pi := range c.Records[ri].Pages.members() {
			usedPages[pi] = true
		}
	}
	sort.Strings(pack.WitnessRecords)
	var pidx []int
	for pi := range usedPages {
		pidx = append(pidx, pi)
	}
	sort.Ints(pidx)
	pack.WitnessPages = c.MaskIDs(maskFromIndices(pidx, len(c.Pages)))
	cert.Packing = pack

	if len(c.Pages) <= enumSubsetLimit {
		proof, err := c.enumerationProof()
		if err != nil {
			return nil, err
		}
		cert.Enumeration = proof
		cert.ProofKind = "ENUMERATION"
		return cert, nil
	}

	// 大页空间：强迫前缀 + 残差穷举。
	rp, err := c.residualProof(solve)
	if err != nil {
		return nil, err
	}
	if rp != nil {
		cert.Residual = rp
		cert.ProofKind = "FORCING_RESIDUAL"
		return cert, nil
	}
	// 残差自由页仍超阈值且无强迫结构：只能提供部分下界，证书显式标注非严密。
	// 即使求解器枚举未截断，也没有可独立重放的完备性证据，故强制声明不完备。
	cert.ProofKind = "PACKING_PARTIAL"
	cert.OptimaComplete = false
	return cert, nil
}

// residualProof 计算强迫前缀与残差自由页上的完整穷举；
// 自由页超过阈值时返回 nil（调用方退化为部分打包证书）。
func (c *Case) residualProof(solve *SolveResult) (*ResidualEnumerationProof, error) {
	forced := newBitset(len(c.Pages))
	forcedMatSet := map[int]bool{}
	var forcedMats []string
	var steps []ForcingStep
	var residualMats []string
	// 单记录材料的全部页是任何可行集的必要成员。
	for _, mat := range c.Materials {
		if len(mat.Records) != 1 {
			residualMats = append(residualMats, mat.ID)
			continue
		}
		ri := mat.Records[0]
		rec := c.Records[ri]
		var fresh []string
		for _, pi := range rec.Pages.members() {
			if !forced.get(pi) {
				fresh = append(fresh, c.Pages[pi].ID)
			}
			forced.set(pi)
		}
		forcedMatSet[mat.Index] = true
		forcedMats = append(forcedMats, mat.ID)
		steps = append(steps, ForcingStep{
			Material:    mat.ID,
			Record:      rec.ID,
			ForcedPages: fresh,
			Reason:      "材料仅有一条校验记录，其全部页必须常驻",
		})
	}
	sort.Strings(forcedMats)
	sort.Strings(residualMats)

	// 自由页 = 被残差材料记录引用、且不在强迫集中的页。
	freeSet := map[int]bool{}
	for _, mat := range c.Materials {
		if forcedMatSet[mat.Index] {
			continue
		}
		for _, ri := range mat.Records {
			for _, pi := range c.Records[ri].Pages.members() {
				if !forced.get(pi) {
					freeSet[pi] = true
				}
			}
		}
	}
	var freeIdx []int
	for pi := range freeSet {
		freeIdx = append(freeIdx, pi)
	}
	sort.Ints(freeIdx)
	if len(freeIdx) > enumSubsetLimit {
		return nil, nil
	}
	freeIDs := c.MaskIDs(maskFromIndices(freeIdx, len(c.Pages)))

	// 在 (forced ∪ freeSubset) 上穷举；可行性仍按完整材料集独立判定。
	n := len(freeIdx)
	root := ""
	residualMin := -1
	total := 1 << n
	for mask := 0; mask < total; mask++ {
		var subset []string
		m := forced.clone()
		for bit := 0; bit < n; bit++ {
			if mask&(1<<bit) != 0 {
				subset = append(subset, freeIDs[bit])
				m.set(freeIdx[bit])
			}
		}
		feasible := c.IsFeasible(m)
		root = hashChainStep(root, subset, feasible, len(subset))
		if feasible && (residualMin == -1 || len(subset) < residualMin) {
			residualMin = len(subset)
		}
	}
	if residualMin == -1 || forced.count()+residualMin != solve.OptimalSize {
		return nil, fmt.Errorf("残差穷举与求解器最优值不一致：forced=%d residual=%d opt=%d",
			forced.count(), residualMin, solve.OptimalSize)
	}
	return &ResidualEnumerationProof{
		ForcedPages:       c.MaskIDs(forced),
		ForcedMaterials:   forcedMats,
		ForcingSteps:      steps,
		ResidualMaterials: residualMats,
		FreePages:         freeIDs,
		SubsetCount:       total,
		ResidualMinSize:   residualMin,
		RootHash:          root,
		ChainAlgorithm:    "sha256(prev|canonical({subset,feasible,size}))",
		Ordering:          "自由页按页编号位掩码 0..2^n-1 字典序；子集内页 ID 升序；强迫集恒定并集",
	}, nil
}

func (c *Case) optimumEntry(m bitset) OptimumEntry {
	e := OptimumEntry{ResidentPages: c.MaskIDs(m), Size: m.count()}
	for _, mat := range c.Materials {
		for _, ri := range mat.Records {
			rec := c.Records[ri]
			if rec.Pages.subsetOf(m) {
				e.Witness = append(e.Witness, FeasibilityWitness{
					Material:    mat.ID,
					Record:      rec.ID,
					RecordPages: append([]string(nil), rec.PageIDs...),
				})
				break
			}
		}
	}
	sort.Slice(e.Witness, func(i, j int) bool { return e.Witness[i].Material < e.Witness[j].Material })
	return e
}

// hashChainStep 与验证器共享的单步哈希规则：
// h_i = sha256(h_{i-1} || "|" || canonical({subset, feasible, size}))，h_0 为空串。
// 空子集必须序列化为 [] 而非 null，两侧约定一致。
func hashChainStep(prev string, subset []string, feasible bool, size int) string {
	if subset == nil {
		subset = []string{}
	}
	payload := struct {
		Subset   []string `json:"subset"`
		Feasible bool     `json:"feasible"`
		Size     int      `json:"size"`
	}{Subset: subset, Feasible: feasible, Size: size}
	canon, err := canonicalJSON(payload)
	if err != nil {
		panic(err) // 仅含基础类型，不会失败
	}
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte("|"))
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil))
}

// enumerationProof 穷举全部页子集并生成哈希链证书。
func (c *Case) enumerationProof() (*EnumerationProof, error) {
	n := len(c.Pages)
	pageIDs := make([]string, n)
	for i, pg := range c.Pages {
		pageIDs[i] = pg.ID
	}
	minSize := -1
	var minFeasibleHashes []string
	root := ""
	total := 1 << n
	for mask := 0; mask < total; mask++ {
		var subset []string
		bs := newBitset(n)
		for bit := 0; bit < n; bit++ {
			if mask&(1<<bit) != 0 {
				subset = append(subset, pageIDs[bit])
				bs.set(bit)
			}
		}
		feasible := c.IsFeasible(bs)
		root = hashChainStep(root, subset, feasible, len(subset))
		if feasible {
			if minSize == -1 || len(subset) < minSize {
				minSize = len(subset)
				minFeasibleHashes = minFeasibleHashes[:0]
			}
			if len(subset) == minSize {
				minFeasibleHashes = append(minFeasibleHashes, root[:12])
			}
		}
	}
	return &EnumerationProof{
		PageCount:      n,
		SubsetCount:    total,
		RootHash:       root,
		ChainAlgorithm: "sha256(prev|canonical({subset,feasible,size}))",
		Ordering:       "按页编号位掩码 0..2^n-1 字典序；子集内页 ID 升序",
		MinFeasible:    minFeasibleHashes,
	}, nil
}
