package forensic

import "sort"

// ChangeKind 描述局部页变化的类型。
type ChangeKind string

const (
	// ChangeWithdraw 撤回一个常驻页（变为非常驻）。
	ChangeWithdraw ChangeKind = "WITHDRAW"
	// ChangeRestore 恢复一个被撤回的页（变为常驻）。
	ChangeRestore ChangeKind = "RESTORE"
)

// PageChange 是一次单点局部变化。
type PageChange struct {
	PageID string
	Kind   ChangeKind
}

// RecheckReport 记录一次局部变化后“实际重查的候选范围”，
// 这是规模夹具的核心计量：依赖闭包之外的记录/材料直接走缓存，零重查。
type RecheckReport struct {
	Revision      int        `json:"revision"`
	Change        PageChange `json:"change"`
	ResidentAfter []string   `json:"resident_after"`
	// TouchedRecords 是引用变化页的记录（候选重查记录）。
	TouchedRecords []string `json:"touched_records"`
	// RecheckedRecords 是实际重新评估存活状态的记录（闭包内、且缓存修订号过期）。
	RecheckedRecords []string `json:"rechecked_records"`
	// CachedRecords 是本次完全未重查、沿用缓存结论的记录数。
	CachedRecords int `json:"cached_records"`
	// RecheckedMaterials 是实际重查的材料（含任一被重查记录）。
	RecheckedMaterials []string `json:"rechecked_materials"`
	// CachedMaterials 是沿用缓存结论的材料数。
	CachedMaterials int `json:"cached_materials"`
	// TotalRecordCandidates / TotalMaterialCandidates 是全量重查时的候选规模，
	// 用于和实际重查范围对照。
	TotalRecordCandidates   int `json:"total_record_candidates"`
	TotalMaterialCandidates int `json:"total_material_candidates"`
	// RecheckRecordRatio 是 RecheckedRecords / 总记录数，直观呈现局部性。
	RecheckRecordRatio float64 `json:"recheck_record_ratio"`
	// StillFeasible 报告变化后当前常驻集是否仍可恢复全部材料。
	StillFeasible bool `json:"still_feasible"`
}

// recordCache 保存每条记录上次评估时的修订号与存活结论。
type recordCache struct {
	revision int
	alive    bool
}

// Engine 在一个固定 Case 上维护常驻集与增量重查缓存。
type Engine struct {
	c *Case

	resident bitset
	revision int
	recCache []recordCache // 每条记录上次评估的修订号与存活结论
	matAlive []bool        // 每个材料当前是否有存活记录

	// 累计计量
	TotalRecordEvaluations int
	TotalMaterialChecks    int
}

// NewEngine 构造引擎；初始常驻集为全部页（未发生任何撤回）。
func NewEngine(c *Case) *Engine {
	n := len(c.Pages)
	res := newBitset(n)
	for i := range c.Pages {
		res.set(i)
	}
	e := &Engine{
		c:        c,
		resident: res,
		recCache: make([]recordCache, len(c.Records)),
		matAlive: make([]bool, len(c.Materials)),
	}
	e.fullBaseline()
	return e
}

// fullBaseline 执行一次全量评估并填满缓存（修订号 0）。
func (e *Engine) fullBaseline() {
	for ri, rec := range e.c.Records {
		alive := rec.Pages.subsetOf(e.resident)
		e.recCache[ri] = recordCache{revision: e.revision, alive: alive}
		e.TotalRecordEvaluations++
	}
	for mi, mat := range e.c.Materials {
		alive := false
		for _, ri := range mat.Records {
			if e.recCache[ri].alive {
				alive = true
				break
			}
		}
		e.matAlive[mi] = alive
		e.TotalMaterialChecks++
	}
}

// ResidentPages 返回当前常驻页 ID（升序）。
func (e *Engine) ResidentPages() []string {
	return e.c.MaskIDs(e.resident)
}

// Apply 施加一次局部页变化并返回增量重查计量。
// 幂等变化（页已是目标状态）产生零重查报告。
func (e *Engine) Apply(ch PageChange) (*RecheckReport, error) {
	pi, ok := e.c.pageByID[ch.PageID]
	if !ok {
		return nil, errUnknownPage(ch.PageID)
	}
	if ch.Kind == ChangeWithdraw && !e.c.Pages[pi].Withdrawable {
		return nil, illegalWithdrawal(ch.PageID)
	}
	rep := &RecheckReport{Change: ch,
		TotalRecordCandidates:   len(e.c.Records),
		TotalMaterialCandidates: len(e.c.Materials),
	}

	currentlyResident := e.resident.get(pi)
	if (ch.Kind == ChangeWithdraw && !currentlyResident) ||
		(ch.Kind == ChangeRestore && currentlyResident) {
		// 幂等：状态不变，闭包内记录结论也不变，零重查。
		e.fillReport(rep, nil, nil)
		rep.ResidentAfter = e.ResidentPages()
		rep.StillFeasible = e.allMaterialsAlive()
		return rep, nil
	}

	if ch.Kind == ChangeWithdraw {
		e.resident.clear(pi)
	} else {
		e.resident.set(pi)
	}
	e.revision++
	rep.Revision = e.revision

	// 候选范围：引用变化页的记录闭包。状态确有变化，闭包内记录全部重查，
	// 闭包外记录的存活结论不受本次单点变化影响，直接沿用缓存。
	touched := append([]int(nil), e.c.Pages[pi].ReferencingRecords...)
	sort.Ints(touched)
	matSet := map[int]bool{}
	var rechecked []int
	for _, ri := range touched {
		alive := e.c.Records[ri].Pages.subsetOf(e.resident)
		e.recCache[ri] = recordCache{revision: e.revision, alive: alive}
		rechecked = append(rechecked, ri)
		e.TotalRecordEvaluations++
		matSet[e.c.Records[ri].Material] = true
	}

	// 材料重查：仅含被重查记录的材料；其余沿用 matAlive 缓存。
	var recheckMats []int
	for mi := range matSet {
		recheckMats = append(recheckMats, mi)
	}
	sort.Ints(recheckMats)
	for _, mi := range recheckMats {
		alive := false
		for _, ri := range e.c.Materials[mi].Records {
			if e.recCache[ri].alive {
				alive = true
				break
			}
		}
		e.matAlive[mi] = alive
		e.TotalMaterialChecks++
	}

	e.fillReport(rep, touched, rechecked)
	rep.RecheckedMaterials = idsOfMaterials(e.c, recheckMats)
	if rep.RecheckedMaterials == nil {
		rep.RecheckedMaterials = []string{}
	}
	rep.CachedMaterials = len(e.c.Materials) - len(recheckMats)
	rep.ResidentAfter = e.ResidentPages()
	rep.StillFeasible = e.allMaterialsAlive()
	return rep, nil
}

func (e *Engine) fillReport(rep *RecheckReport, touched, rechecked []int) {
	rep.TouchedRecords = make([]string, 0, len(touched))
	for _, ri := range touched {
		rep.TouchedRecords = append(rep.TouchedRecords, e.c.Records[ri].ID)
	}
	rep.RecheckedRecords = make([]string, 0, len(rechecked))
	for _, ri := range rechecked {
		rep.RecheckedRecords = append(rep.RecheckedRecords, e.c.Records[ri].ID)
	}
	sort.Strings(rep.TouchedRecords)
	sort.Strings(rep.RecheckedRecords)
	rep.CachedRecords = len(e.c.Records) - len(rechecked)
	if len(e.c.Records) > 0 {
		rep.RecheckRecordRatio = float64(len(rechecked)) / float64(len(e.c.Records))
	}
}

func (e *Engine) allMaterialsAlive() bool {
	for mi := range e.c.Materials {
		if !e.matAlive[mi] {
			return false
		}
	}
	return true
}

func idsOfMaterials(c *Case, idxs []int) []string {
	var out []string
	for _, mi := range idxs {
		out = append(out, c.Materials[mi].ID)
	}
	sort.Strings(out)
	return out
}

type pageError string

func (e pageError) Error() string { return "unknown page: " + string(e) }

func errUnknownPage(id string) error { return pageError(id) }

type withdrawalError string

func (e withdrawalError) Error() string {
	return "illegal withdrawal of non-withdrawable page: " + string(e)
}

func illegalWithdrawal(id string) error { return withdrawalError(id) }
