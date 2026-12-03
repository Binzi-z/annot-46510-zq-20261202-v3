// Package certverify 独立复验 forensic 验收证书：不导入求解器包，
// 仅依据原始输入与证书内容重新规范化、重新枚举/重放并逐项比对。
// 任何对求解器自身正确性的信任都不会进入本包的判定。
package certverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// Input 与 forensic.Input 的线路格式保持一致，但属于本包独立类型。
type Input struct {
	CaseID   string        `json:"case_id"`
	Capacity int           `json:"capacity"`
	Pages    []InputPage   `json:"pages"`
	Records  []InputRecord `json:"records"`
}

type InputPage struct {
	ID           string `json:"id"`
	Layer        int    `json:"layer"`
	Withdrawable *bool  `json:"withdrawable"`
}

type InputRecord struct {
	ID       string   `json:"id"`
	Layer    int      `json:"layer"`
	Material string   `json:"material"`
	Pages    []string `json:"pages"`
}

// Certificate 是验证视角的证书结构（只取复验所需字段）。
type Certificate struct {
	SchemaVersion string `json:"schema_version"`
	CaseID        string `json:"case_id"`
	InputDigest   string `json:"input_digest"`

	OptimalSize    int            `json:"optimal_size"`
	Capacity       int            `json:"capacity"`
	WithinCapacity bool           `json:"within_capacity"`
	ClaimedOptima  []OptimumEntry `json:"claimed_optima"`
	OptimaComplete bool           `json:"optima_complete"`

	Enumeration *EnumerationProof         `json:"enumeration_proof,omitempty"`
	Residual    *ResidualEnumerationProof `json:"residual_proof,omitempty"`
	Packing     *PackingProof             `json:"packing_proof,omitempty"`
	ProofKind   string                    `json:"proof_kind"`

	MaterialReports   []MaterialReport   `json:"material_reports"`
	RobustMaterials   []string           `json:"robust_materials"`
	WithdrawalImpacts []WithdrawalImpact `json:"withdrawal_impacts"`
}

type OptimumEntry struct {
	ResidentPages []string             `json:"resident_pages"`
	Size          int                  `json:"size"`
	Witness       []FeasibilityWitness `json:"witness"`
}

type FeasibilityWitness struct {
	Material    string   `json:"material"`
	Record      string   `json:"record"`
	RecordPages []string `json:"record_pages"`
}

type EnumerationProof struct {
	PageCount      int      `json:"page_count"`
	SubsetCount    int      `json:"subset_count"`
	RootHash       string   `json:"root_hash"`
	ChainAlgorithm string   `json:"chain_algorithm"`
	Ordering       string   `json:"ordering"`
	MinFeasible    []string `json:"min_feasible_subsets"`
}

type PackingProof struct {
	Bound          int      `json:"bound"`
	WitnessRecords []string `json:"witness_records"`
	WitnessPages   []string `json:"witness_pages"`
	Note           string   `json:"note"`
	Airtight       bool     `json:"airtight"`
}

type ForcingStep struct {
	Material    string   `json:"material"`
	Record      string   `json:"record"`
	ForcedPages []string `json:"forced_pages"`
	Reason      string   `json:"reason"`
}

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

type MaterialReport struct {
	MaterialID                 string   `json:"material_id"`
	RecordCount                int      `json:"record_count"`
	SharedPages                []string `json:"shared_pages"`
	SinglePointPages           []string `json:"single_point_pages"`
	FatalWithdrawals           []string `json:"fatal_withdrawals"`
	MaxDisjointRecords         int      `json:"max_disjoint_records"`
	DisjointWitness            []string `json:"disjoint_witness"`
	Class                      string   `json:"class"`
	SurvivesAnyLegalWithdrawal bool     `json:"survives_any_legal_withdrawal"`
}

type WithdrawalImpact struct {
	PageID             string   `json:"page_id"`
	Layer              int      `json:"layer"`
	LayersSpanned      []int    `json:"layers_spanned"`
	InvalidatedRecords []string `json:"invalidated_records"`
	AffectedMaterials  []string `json:"affected_materials"`
	KilledMaterials    []string `json:"killed_materials"`
}

// Result 汇总复验结论。
type Result struct {
	OK       bool
	Checks   []string // 通过的检查
	Failures []string // 失败项（任一非空即 OK=false）
}

func (r *Result) pass(msg string) { r.Checks = append(r.Checks, "PASS: "+msg) }
func (r *Result) fail(msg string) { r.Failures = append(r.Failures, "FAIL: "+msg); r.OK = false }

// model 是验证器私有的规范化模型，规则与求解器文档逐条对应。
type model struct {
	pageOrder []string
	pageRank  map[string]int // 页 ID -> 规范化页编号（与求解器位向量下标同义）
	withdraw  map[string]bool
	pageLayer map[string]int
	// material -> records; each record = sorted unique page set
	matRecords map[string][][]string
	recIDOf    map[string][]string // material -> record ids（平行于 matRecords）
	// record id -> pages / material / layer
	recPages map[string][]string
	recMat   map[string]string
	recLayer map[string]int
}

// normalize 独立重放规范化规则。
func normalize(in *Input) (*model, error) {
	m := &model{
		pageRank:   map[string]int{},
		withdraw:   map[string]bool{},
		pageLayer:  map[string]int{},
		matRecords: map[string][][]string{},
		recIDOf:    map[string][]string{},
		recPages:   map[string][]string{},
		recMat:     map[string]string{},
		recLayer:   map[string]int{},
	}
	seenPage := map[string]bool{}
	for _, p := range in.Pages {
		if p.ID == "" {
			return nil, fmt.Errorf("empty page id")
		}
		if seenPage[p.ID] {
			continue
		}
		seenPage[p.ID] = true
		m.pageOrder = append(m.pageOrder, p.ID)
		w := true
		if p.Withdrawable != nil {
			w = *p.Withdrawable
		}
		m.withdraw[p.ID] = w
		m.pageLayer[p.ID] = p.Layer
	}
	seenRec := map[string]int{}
	type raw struct {
		id, mat string
		layer   int
		pages   []string
	}
	var raws []raw
	for ord, r := range in.Records {
		if r.Layer < 1 || r.Layer > 3 {
			return nil, fmt.Errorf("layer out of range")
		}
		if r.Material == "" {
			return nil, fmt.Errorf("empty material")
		}
		base := r.ID
		if base == "" {
			base = fmt.Sprintf("REC#%d", ord)
		}
		id := base
		if n := seenRec[base]; n > 0 {
			id = fmt.Sprintf("%s#%d", base, n+1)
			seenRec[base] = n + 1
		} else {
			seenRec[base] = 1
		}
		raws = append(raws, raw{id: id, mat: r.Material, layer: r.Layer, pages: r.Pages})
	}
	sort.SliceStable(raws, func(i, j int) bool {
		if raws[i].mat != raws[j].mat {
			return raws[i].mat < raws[j].mat
		}
		return raws[i].id < raws[j].id
	})
	keySeen := map[string]map[string]bool{}
	for _, r := range raws {
		uniq := map[string]bool{}
		var ordered []string
		for _, pid := range r.pages {
			if pid == "" {
				return nil, fmt.Errorf("empty page reference")
			}
			if !uniq[pid] {
				uniq[pid] = true
				ordered = append(ordered, pid)
			}
		}
		if len(ordered) == 0 {
			return nil, fmt.Errorf("record without pages")
		}
		for _, pid := range ordered {
			if !seenPage[pid] {
				seenPage[pid] = true
				m.pageOrder = append(m.pageOrder, pid)
				m.withdraw[pid] = true
				m.pageLayer[pid] = 0
			}
		}
		sort.Strings(ordered)
		key := stringsJoin(ordered, "|")
		if keySeen[r.mat] == nil {
			keySeen[r.mat] = map[string]bool{}
		}
		if keySeen[r.mat][key] {
			continue
		}
		keySeen[r.mat][key] = true
		m.matRecords[r.mat] = append(m.matRecords[r.mat], append([]string(nil), ordered...))
		m.recIDOf[r.mat] = append(m.recIDOf[r.mat], r.id)
		m.recPages[r.id] = append([]string(nil), ordered...)
		m.recMat[r.id] = r.mat
		m.recLayer[r.id] = r.layer
	}
	if len(m.matRecords) == 0 {
		return nil, fmt.Errorf("no materials")
	}
	for i, pid := range m.pageOrder {
		m.pageRank[pid] = i
	}
	return m, nil
}

func stringsJoin(parts []string, sep string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += sep
		}
		out += p
	}
	return out
}

func (m *model) feasible(resident map[string]bool) bool {
	for mat, recs := range m.matRecords {
		ok := false
		for _, pages := range recs {
			all := true
			for _, p := range pages {
				if !resident[p] {
					all = false
					break
				}
			}
			if all {
				ok = true
				break
			}
		}
		_ = mat
		if !ok {
			return false
		}
	}
	return true
}

// Verify 用原始输入字节与证书字节执行完整独立复验。
func Verify(rawInput, rawCert []byte) (*Result, error) {
	r := &Result{OK: true}

	var in Input
	if err := json.Unmarshal(rawInput, &in); err != nil {
		return nil, fmt.Errorf("input decode: %w", err)
	}
	var cert Certificate
	if err := json.Unmarshal(rawCert, &cert); err != nil {
		return nil, fmt.Errorf("cert decode: %w", err)
	}

	// 1. 输入摘要独立复算。
	digest, err := canonicalDigest(rawInput)
	if err != nil {
		return nil, err
	}
	if digest != cert.InputDigest {
		r.fail(fmt.Sprintf("输入摘要不一致：证书=%s 复算=%s", cert.InputDigest, digest))
	} else {
		r.pass("输入摘要 sha256 复算一致")
	}

	m, err := normalize(&in)
	if err != nil {
		return nil, fmt.Errorf("normalize: %w", err)
	}
	r.pass("规范化规则独立重放成功（重复索引/重复 ID/未知页/同集折叠）")

	// 2. 声称最优集：规模一致、各自可行、见证诚实。
	for _, opt := range cert.ClaimedOptima {
		if opt.Size != len(opt.ResidentPages) {
			r.fail(fmt.Sprintf("最优集 %v 规模字段不诚实", opt.ResidentPages))
			continue
		}
		if !m.sortedUniqueByRank(opt.ResidentPages) {
			r.fail(fmt.Sprintf("最优集 %v 非按页编号升序去重", opt.ResidentPages))
		}
		res := map[string]bool{}
		for _, p := range opt.ResidentPages {
			res[p] = true
		}
		if !m.feasible(res) {
			r.fail(fmt.Sprintf("声称最优集 %v 实际不可行", opt.ResidentPages))
			continue
		}
		if len(opt.Witness) != len(m.matRecords) {
			r.fail(fmt.Sprintf("最优集 %v 见证未覆盖全部材料", opt.ResidentPages))
			continue
		}
		for _, w := range opt.Witness {
			pages, ok := findRecord(m, w.Material, w.Record)
			if !ok {
				r.fail(fmt.Sprintf("见证记录 %s/%s 不存在", w.Material, w.Record))
				continue
			}
			if !equalStrings(pages, w.RecordPages) {
				r.fail(fmt.Sprintf("见证记录 %s 页集合与输入不符", w.Record))
				continue
			}
			for _, p := range pages {
				if !res[p] {
					r.fail(fmt.Sprintf("见证记录 %s 依赖非常驻页 %s", w.Record, p))
				}
			}
		}
	}
	r.pass("全部声称最优集均独立判定可行，且逐材料见证诚实")

	// 3. 按证明类型独立确认最优性与完备性。
	switch cert.ProofKind {
	case "ENUMERATION":
		r.verifyEnumeration(m, &cert)
	case "FORCING_RESIDUAL":
		r.verifyResidual(m, &cert)
	case "PACKING_PARTIAL":
		r.verifyPartial(m, &cert)
	default:
		r.fail("未知 proof_kind: " + cert.ProofKind)
	}

	// 4. 打包下界（两种证明都必须附带且诚实）。
	r.verifyPacking(m, &cert)

	// 5. 容量判定。
	wantWithin := cert.Capacity <= 0 || cert.OptimalSize <= cert.Capacity
	if wantWithin != cert.WithinCapacity {
		r.fail("容量约束判定与复算不一致")
	} else {
		r.pass("容量约束判定一致")
	}

	// 6. 鲁棒性与撤回影响逐项复算。
	r.verifyRobustness(m, &cert)
	return r, nil
}

func (r *Result) verifyEnumeration(m *model, cert *Certificate) {
	ep := cert.Enumeration
	if ep == nil {
		r.fail("ENUMERATION 证明缺少 enumeration_proof")
		return
	}
	if ep.PageCount != len(m.pageOrder) || ep.SubsetCount != 1<<len(m.pageOrder) {
		r.fail("穷举证明页数量/子集数量与规范化模型不符")
		return
	}
	root := ""
	minSize := -1
	var trueMinima [][]string
	total := 1 << len(m.pageOrder)
	for mask := 0; mask < total; mask++ {
		var subset []string
		res := map[string]bool{}
		for bit, pid := range m.pageOrder {
			if mask&(1<<bit) != 0 {
				subset = append(subset, pid)
				res[pid] = true
			}
		}
		feasible := m.feasible(res)
		root = chainStep(root, subset, feasible, len(subset))
		if feasible {
			if minSize == -1 || len(subset) < minSize {
				minSize = len(subset)
				trueMinima = trueMinima[:0]
			}
			if len(subset) == minSize {
				trueMinima = append(trueMinima, append([]string(nil), subset...))
			}
		}
	}
	if root != ep.RootHash {
		r.fail("穷举哈希链 root_hash 复算不一致——证书内容不可信")
		return
	}
	r.pass(fmt.Sprintf("穷举 %d 个子集的哈希链 root_hash 完全一致", total))
	if minSize != cert.OptimalSize {
		r.fail(fmt.Sprintf("穷举最优值 %d 与证书 %d 不符", minSize, cert.OptimalSize))
		return
	}
	r.pass(fmt.Sprintf("穷举确认最优常驻页数 = %d（不存在更小可行集）", minSize))

	var claimed [][]string
	for _, o := range cert.ClaimedOptima {
		claimed = append(claimed, o.ResidentPages)
	}
	rankLex := func(a, b []string) bool { return m.rankLexLess(a, b) }
	sort.Slice(claimed, func(i, j int) bool { return rankLex(claimed[i], claimed[j]) })
	sort.Slice(trueMinima, func(i, j int) bool { return rankLex(trueMinima[i], trueMinima[j]) })
	if !equalNested(claimed, trueMinima) {
		r.fail("证书声称最优集与穷举得到的全部最小可行集不一致（遗漏或多余）")
		return
	}
	if !cert.OptimaComplete {
		r.fail("穷举场景下 optima_complete 必须为 true")
		return
	}
	r.pass(fmt.Sprintf("全部 %d 个最优解与穷举结果逐一吻合，完备性成立", len(trueMinima)))
}

func (r *Result) verifyResidual(m *model, cert *Certificate) {
	rp := cert.Residual
	if rp == nil {
		r.fail("FORCING_RESIDUAL 证明缺少 residual_proof")
		return
	}

	// 1. 独立推出强迫集：恰好是全部单记录材料的页并集。
	resident := map[string]bool{}
	var forcedMats, residualMats []string
	stepByMat := map[string]ForcingStep{}
	for _, st := range rp.ForcingSteps {
		stepByMat[st.Material] = st
	}
	for mat, recs := range m.matRecords {
		if len(recs) == 1 {
			forcedMats = append(forcedMats, mat)
			st, ok := stepByMat[mat]
			if !ok {
				r.fail("强迫步骤缺失材料: " + mat)
				return
			}
			var fresh []string
			for _, p := range recs[0] {
				if !resident[p] {
					fresh = append(fresh, p)
					resident[p] = true
				}
			}
			// 校验步骤内记录 ID 与新增页。
			if !contains(m.recIDOf[mat], st.Record) || !equalStrings(fresh, st.ForcedPages) {
				r.fail(fmt.Sprintf("强迫步骤 %s 复算不一致", mat))
				return
			}
		} else {
			residualMats = append(residualMats, mat)
		}
	}
	sort.Strings(forcedMats)
	sort.Strings(residualMats)
	if !equalStrings(forcedMats, rp.ForcedMaterials) || !equalStrings(residualMats, rp.ResidualMaterials) {
		r.fail("强迫/残差材料划分复算不一致")
		return
	}
	forcedList := m.pageIDsSorted(resident)
	if !equalStrings(forcedList, rp.ForcedPages) {
		r.fail("强迫集复算与证书 forced_pages 不一致")
		return
	}

	// 2. 独立推出自由页空间：残差材料记录页中不属于强迫集的页。
	freeSet := map[string]bool{}
	for _, mat := range residualMats {
		for _, pages := range m.matRecords[mat] {
			for _, p := range pages {
				if !resident[p] {
					freeSet[p] = true
				}
			}
		}
	}
	freePages := m.pageIDsSorted(freeSet)
	if !equalStrings(freePages, rp.FreePages) || rp.SubsetCount != 1<<len(freePages) {
		r.fail("残差自由页空间/子集数量复算不一致")
		return
	}

	// 3. 重放自由页空间上的完整穷举哈希链。
	n := len(freePages)
	root := ""
	residualMin := -1
	var trueMinima [][]string
	for mask := 0; mask < 1<<n; mask++ {
		var subset []string
		trial := map[string]bool{}
		for k := range resident {
			trial[k] = true
		}
		for bit := 0; bit < n; bit++ {
			if mask&(1<<bit) != 0 {
				subset = append(subset, freePages[bit])
				trial[freePages[bit]] = true
			}
		}
		feasible := m.feasible(trial)
		root = chainStep(root, subset, feasible, len(subset))
		if feasible {
			if residualMin == -1 || len(subset) < residualMin {
				residualMin = len(subset)
				trueMinima = trueMinima[:0]
			}
			if len(subset) == residualMin {
				full := append(append([]string(nil), forcedList...), subset...)
				trueMinima = append(trueMinima, full)
			}
		}
	}
	if root != rp.RootHash {
		r.fail("残差穷举哈希链 root_hash 复算不一致")
		return
	}
	if residualMin != rp.ResidualMinSize {
		r.fail("残差最小规模复算不一致")
		return
	}
	optSize := len(forcedList) + residualMin
	if optSize != cert.OptimalSize {
		r.fail(fmt.Sprintf("强迫+残差最优值 %d 与证书 %d 不符", optSize, cert.OptimalSize))
		return
	}

	// 4. 完备性：证书声称最优集必须与穷举得到的全部最小集一致。
	for k := range trueMinima {
		trueMinima[k] = m.pageSliceSorted(trueMinima[k])
	}
	var claimed [][]string
	for _, o := range cert.ClaimedOptima {
		claimed = append(claimed, o.ResidentPages)
	}
	rankLex := func(a, b []string) bool { return m.rankLexLess(a, b) }
	sort.Slice(claimed, func(i, j int) bool { return rankLex(claimed[i], claimed[j]) })
	sort.Slice(trueMinima, func(i, j int) bool { return rankLex(trueMinima[i], trueMinima[j]) })
	if !equalNested(claimed, trueMinima) {
		r.fail("证书声称最优集与残差穷举的全部最小集不一致")
		return
	}
	if !cert.OptimaComplete {
		r.fail("残差穷举场景下 optima_complete 必须为 true")
		return
	}
	r.pass(fmt.Sprintf("强迫 %d 页 + 残差穷举 %d 子集独立重放成功，最优值 %d 与全部 %d 个最优解得证",
		len(forcedList), 1<<n, optSize, len(trueMinima)))
}

func (r *Result) verifyPartial(m *model, cert *Certificate) {
	// 部分证明：打包下界若恰好等于声称最优值则仍严密；否则证书必须诚实标注非完备。
	if cert.Packing != nil && cert.Packing.Airtight && cert.Packing.Bound == cert.OptimalSize {
		r.pass("PACKING_PARTIAL 下打包下界恰好触及最优值，最优性仍可独立确认")
		// 声称最优集至少都要可行（通用检查已覆盖），完备性无法保证时必须显式标注。
		if cert.OptimaComplete {
			r.fail("非严密部分证明不应声称 optima_complete=true")
		}
		return
	}
	if cert.OptimaComplete {
		r.fail("PACKING_PARTIAL 且打包下界未触及最优值时不得声称完备")
		return
	}
	r.pass("PACKING_PARTIAL：证书诚实标注为非完备下界证明，声称最优集已逐项验证可行")
}

func (r *Result) verifyPacking(m *model, cert *Certificate) {
	pp := cert.Packing
	if pp == nil {
		r.fail("缺少打包下界证明")
		return
	}
	// 见证记录必须两两页不相交，且每材料至多一条。
	matUsed := map[string]bool{}
	pageUsed := map[string]bool{}
	var witnessPages []string
	for _, rid := range pp.WitnessRecords {
		pages, ok := m.recPages[rid]
		if !ok {
			r.fail("打包见证记录不存在: " + rid)
			return
		}
		mat := m.recMat[rid]
		if matUsed[mat] {
			r.fail("打包见证在同一材料中取了多条记录: " + mat)
			return
		}
		matUsed[mat] = true
		for _, p := range pages {
			if pageUsed[p] {
				r.fail("打包见证记录共享页 " + p + "，不相交性不成立")
				return
			}
			pageUsed[p] = true
			witnessPages = append(witnessPages, p)
		}
	}
	m.pageSliceSorted(witnessPages)
	if !equalStrings(witnessPages, pp.WitnessPages) {
		r.fail("打包见证页集合复算与证书不符")
		return
	}
	if pp.Bound != len(pp.WitnessRecords) {
		r.fail("打包下界数值与见证记录数不符")
		return
	}
	if pp.Bound > cert.OptimalSize {
		r.fail("打包下界超过声称最优值，证书自相矛盾")
		return
	}
	r.pass(fmt.Sprintf("打包下界 %d 独立验证：见证两两页不相交、每材料至多一条", pp.Bound))
}

func (r *Result) verifyRobustness(m *model, cert *Certificate) {
	if len(cert.MaterialReports) != len(m.matRecords) {
		r.fail("材料报告数量与规范化模型不符")
		return
	}
	var robust []string
	for _, rep := range cert.MaterialReports {
		recs, ok := m.matRecords[rep.MaterialID]
		if !ok {
			r.fail("报告引用未知材料: " + rep.MaterialID)
			continue
		}
		if rep.RecordCount != len(recs) {
			r.fail(fmt.Sprintf("材料 %s 记录数复算不符", rep.MaterialID))
		}
		freq := map[string]int{}
		for _, pages := range recs {
			for _, p := range pages {
				freq[p]++
			}
		}
		var shared, singles []string
		for p, n := range freq {
			if n >= 2 {
				shared = append(shared, p)
			}
			if n == len(recs) && m.withdraw[p] {
				singles = append(singles, p)
			}
		}
		m.pageSliceSorted(shared)
		m.pageSliceSorted(singles)
		if !equalStrings(shared, rep.SharedPages) {
			r.fail(fmt.Sprintf("材料 %s 共享页复算 %v 与证书 %v 不符", rep.MaterialID, shared, rep.SharedPages))
		}
		if !equalStrings(singles, rep.SinglePointPages) || !equalStrings(singles, rep.FatalWithdrawals) {
			r.fail(fmt.Sprintf("材料 %s 致命单点页复算不符", rep.MaterialID))
		}
		wantSurvive := len(singles) == 0
		if wantSurvive != rep.SurvivesAnyLegalWithdrawal {
			r.fail(fmt.Sprintf("材料 %s 撤回鲁棒性判定不符", rep.MaterialID))
		}
		// 最大不相交记录数独立穷举。
		wantMax := maxDisjoint(recs)
		if wantMax != rep.MaxDisjointRecords {
			r.fail(fmt.Sprintf("材料 %s 最大不相交记录数复算 %d 与证书 %d 不符", rep.MaterialID, wantMax, rep.MaxDisjointRecords))
		} else if !disjointWitnessHonest(recs, m.recIDOf[rep.MaterialID], rep.DisjointWitness, wantMax) {
			r.fail(fmt.Sprintf("材料 %s 不相交见证不诚实", rep.MaterialID))
		}
		wantClass := "FRAGILE"
		if len(singles) == 0 {
			if wantMax == len(recs) {
				wantClass = "INDEPENDENT"
			} else {
				wantClass = "INTERLOCKING"
			}
		}
		if wantClass != rep.Class {
			r.fail(fmt.Sprintf("材料 %s 分类复算 %s 与证书 %s 不符", rep.MaterialID, wantClass, rep.Class))
		}
		if wantSurvive {
			robust = append(robust, rep.MaterialID)
		}
	}
	sort.Strings(robust)
	if !equalStrings(robust, cert.RobustMaterials) {
		r.fail("鲁棒材料集合复算与证书不符")
	} else {
		r.pass(fmt.Sprintf("鲁棒性/独立性/分类逐项复算一致，鲁棒材料 %v", robust))
	}

	// 撤回影响：按页引用关系独立复算。
	impactByPage := map[string]WithdrawalImpact{}
	for _, imp := range cert.WithdrawalImpacts {
		impactByPage[imp.PageID] = imp
	}
	nImpacts := 0
	for _, pid := range m.pageOrder {
		if !m.withdraw[pid] {
			if _, present := impactByPage[pid]; present {
				r.fail("不可撤回页不应出现在撤回影响中: " + pid)
			}
			continue
		}
		nImpacts++
		imp, ok := impactByPage[pid]
		if !ok {
			r.fail("缺少撤回影响条目: " + pid)
			continue
		}
		var invRecs, affMats, killed []string
		affSet := map[string]bool{}
		killSet := map[string]bool{}
		layerSet := map[int]bool{}
		for mat, recs := range m.matRecords {
			matTouched := false
			matSurvives := false
			for k, pages := range recs {
				if contains(pages, pid) {
					matTouched = true
					rid := m.recIDOf[mat][k]
					invRecs = append(invRecs, rid)
					layerSet[m.recLayer[rid]] = true
				} else {
					matSurvives = true
				}
			}
			if matTouched {
				affSet[mat] = true
				if !matSurvives {
					killSet[mat] = true
				}
			}
		}
		for mat := range affSet {
			affMats = append(affMats, mat)
		}
		for mat := range killSet {
			killed = append(killed, mat)
		}
		var spanned []int
		for l := range layerSet {
			spanned = append(spanned, l)
		}
		sort.Ints(spanned)
		sort.Strings(invRecs)
		sort.Strings(affMats)
		sort.Strings(killed)
		if !equalStrings(invRecs, imp.InvalidatedRecords) ||
			!equalStrings(affMats, imp.AffectedMaterials) ||
			!equalStrings(killed, imp.KilledMaterials) {
			r.fail(fmt.Sprintf("页 %s 撤回影响复算不符", pid))
		}
		if m.pageLayer[pid] != imp.Layer || !equalInts(spanned, imp.LayersSpanned) {
			r.fail(fmt.Sprintf("页 %s 层归属/跨层跨度复算不符：得 (%d,%v) 证书 (%d,%v)",
				pid, m.pageLayer[pid], spanned, imp.Layer, imp.LayersSpanned))
		}
	}
	if len(cert.WithdrawalImpacts) != nImpacts {
		r.fail("撤回影响条目数量与可撤回页数量不符")
	} else {
		r.pass("全部单页撤回影响（仅共享分支失效）独立复算一致")
	}
}

// ---- 小工具 ----

func findRecord(m *model, mat, rid string) ([]string, bool) {
	for k, id := range m.recIDOf[mat] {
		if id == rid {
			return m.matRecords[mat][k], true
		}
	}
	return nil, false
}

func maxDisjoint(recs [][]string) int {
	best := 0
	used := map[string]bool{}
	var dfs func(start, n int)
	dfs = func(start, n int) {
		if n > best {
			best = n
		}
		for i := start; i < len(recs); i++ {
			collide := false
			for _, p := range recs[i] {
				if used[p] {
					collide = true
					break
				}
			}
			if collide {
				continue
			}
			for _, p := range recs[i] {
				used[p] = true
			}
			dfs(i+1, n+1)
			for _, p := range recs[i] {
				delete(used, p)
			}
		}
	}
	dfs(0, 0)
	return best
}

func disjointWitnessHonest(recs [][]string, ids []string, witnessIDs []string, want int) bool {
	if len(witnessIDs) != want {
		return false
	}
	used := map[string]bool{}
	hit := 0
	for _, wid := range witnessIDs {
		var pages []string
		for k, id := range ids {
			if id == wid {
				pages = recs[k]
			}
		}
		if pages == nil {
			return false
		}
		for _, p := range pages {
			if used[p] {
				return false
			}
			used[p] = true
		}
		hit++
	}
	return hit == want
}

func chainStep(prev string, subset []string, feasible bool, size int) string {
	payload := map[string]any{
		"subset":   orEmpty(subset),
		"feasible": feasible,
		"size":     size,
	}
	canon := canonicalBytes(payload)
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte("|"))
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil))
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalNested(a, b [][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !equalStrings(a[i], b[i]) {
			return false
		}
	}
	return true
}

// sortedUniqueByRank 校验页 ID 列表按规范化页编号严格升序且无重复。
func (m *model) sortedUniqueByRank(s []string) bool {
	for i := 1; i < len(s); i++ {
		if m.pageRank[s[i-1]] >= m.pageRank[s[i]] {
			return false
		}
	}
	return true
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// pageIDsSorted 按规范化页编号排序页 ID（求解器的 MaskIDs 同序）。
func (m *model) pageIDsSorted(set map[string]bool) []string {
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return m.pageRank[out[i]] < m.pageRank[out[j]] })
	return out
}

// pageSliceSorted 对已收集的页 ID 切片按页编号原地排序。
func (m *model) pageSliceSorted(ids []string) []string {
	sort.Slice(ids, func(i, j int) bool { return m.pageRank[ids[i]] < m.pageRank[ids[j]] })
	return ids
}

// rankLexLess 按页编号字典序比较两个页 ID 集合（与求解器最优集排序同义）。
func (m *model) rankLexLess(a, b []string) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		ra, rb := m.pageRank[a[i]], m.pageRank[b[i]]
		if ra != rb {
			return ra < rb
		}
	}
	return len(a) < len(b)
}

// canonicalDigest / canonicalBytes 是验证器自带的规范 JSON 实现，
// 与求解器侧规则相同但代码独立，避免共享代码削弱“独立检查”。
func canonicalDigest(raw []byte) (string, error) {
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return "", err
	}
	b := canonicalBytes(generic)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func canonicalBytes(v any) []byte {
	var buf bytes.Buffer
	writeCanon(&buf, v)
	return buf.Bytes()
}

func writeCanon(buf *bytes.Buffer, v any) {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		b, _ := json.Marshal(t)
		buf.Write(b)
	case json.Number:
		buf.WriteString(string(t))
	case float64:
		if t == float64(int64(t)) {
			fmt.Fprintf(buf, "%d", int64(t))
		} else {
			fmt.Fprintf(buf, "%g", t)
		}
	case []any:
		buf.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanon(buf, e)
		}
		buf.WriteByte(']')
	case map[string]any:
		var keys []string
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			writeCanon(buf, t[k])
		}
		buf.WriteByte('}')
	default:
		b, _ := json.Marshal(t)
		var g any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		_ = dec.Decode(&g)
		writeCanon(buf, g)
	}
}
