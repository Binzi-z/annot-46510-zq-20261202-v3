package forensic

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// LayerCount 是隔离取证程序固定的只读工作层级数。
const LayerCount = 3

// InputPage 是输入文件中的页声明。
type InputPage struct {
	ID           string `json:"id"`
	Layer        int    `json:"layer"`        // 可选：页的归属层（1..3）；0 表示未声明
	Withdrawable *bool  `json:"withdrawable"` // 缺省视为 true
}

// InputRecord 是输入文件中的校验记录（恢复路径）。
type InputRecord struct {
	ID       string   `json:"id"`
	Layer    int      `json:"layer"`    // 1..3，必填
	Material string   `json:"material"` // 所属封存材料 ID，必填
	Pages    []string `json:"pages"`    // 引用的底层页；重复索引会被规范化
}

// Input 是验收工具的合成输入。
type Input struct {
	CaseID   string        `json:"case_id"`
	Capacity int           `json:"capacity"` // 常驻页容量约束 K；<=0 表示无约束
	Pages    []InputPage   `json:"pages"`
	Records  []InputRecord `json:"records"`
}

// Page 是规范化后的底层页。
type Page struct {
	ID           string
	Index        int // 全局页编号，即位向量下标
	Layer        int // 0 表示输入未声明
	Withdrawable bool
	// ReferencingRecords 是引用本页的记录下标（规范化后的 Record.Index）。
	ReferencingRecords []int
	// LayersSpanned 在本页被多层记录引用时给出去重升序的层号；用于跨层同页诊断。
	LayersSpanned []int
}

// Record 是规范化后的校验记录。
type Record struct {
	Index      int
	ID         string
	Layer      int
	Material   int // 材料下标
	MaterialID string
	Pages      bitset
	PageIDs    []string // 规范化去重后的升序页 ID
}

// Material 是规范化后的封存材料。
type Material struct {
	Index   int
	ID      string
	Records []int // 记录下标，按记录 ID 升序
}

// Diagnostic 记录规范化阶段发现的结构性问题，全部是确定性的。
type Diagnostic struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Case 是规范化后的求解模型。
type Case struct {
	ID          string
	Capacity    int
	Pages       []*Page
	Records     []*Record
	Materials   []*Material
	Diagnostics []Diagnostic

	pageByID map[string]int
	matByID  map[string]int
}

// ResidentMask 把页 ID 集合翻译为页位向量。
func (c *Case) ResidentMask(ids []string) bitset {
	m := newBitset(len(c.Pages))
	for _, id := range ids {
		if i, ok := c.pageByID[id]; ok {
			m.set(i)
		}
	}
	return m
}

// MaskIDs 把页位向量翻译回升序页 ID；空集合返回非 nil 空切片（序列化为 [] 而非 null）。
func (c *Case) MaskIDs(m bitset) []string {
	idx := m.members()
	out := make([]string, 0, len(idx))
	for _, i := range idx {
		out = append(out, c.Pages[i].ID)
	}
	return out
}

// IsFeasible 报告常驻集合 m 是否能恢复全部材料（每个材料至少一条记录存活）。
func (c *Case) IsFeasible(m bitset) bool {
	for _, mat := range c.Materials {
		if !c.materialCovered(mat.Index, m) {
			return false
		}
	}
	return true
}

func (c *Case) materialCovered(mi int, m bitset) bool {
	for _, ri := range c.Materials[mi].Records {
		if c.Records[ri].Pages.subsetOf(m) {
			return true
		}
	}
	return false
}

func (c *Case) diag(code, detail string) {
	c.Diagnostics = append(c.Diagnostics, Diagnostic{Code: code, Detail: detail})
}

// rawNorm 是第一遍规范化的中间产物。
type rawNorm struct {
	id       string
	layer    int
	material string
	pageIDs  []string // 去重后、尚未排序
}

// Build 把原始输入规范化为可求解的 Case。
//
// 规范化规则（确定性，证书验证器必须独立复现同一规则）：
//  1. 页 ID 重复：保留首次声明，后续计入 DUPLICATE_PAGE 诊断。
//  2. 记录 ID 重复或缺省：按出现次序改写为 "原ID#序号"，计入 DUPLICATE_RECORD_ID。
//  3. 记录内重复页索引：去重，计入 DUPLICATE_PAGE_INDEX。
//  4. 记录引用未知页：自动登记为可撤回、无归属层页，计入 UNKNOWN_PAGE_AUTOREGISTERED。
//  5. 同一材料下页集合相同的记录：保留先出现者，其余计入 REDUNDANT_RECORD。
//  6. 层号越界、空材料引用、无记录材料等硬性错误直接返回 error。
func Build(in *Input) (*Case, error) {
	c := &Case{
		ID:       in.CaseID,
		Capacity: in.Capacity,
		pageByID: map[string]int{},
		matByID:  map[string]int{},
	}

	// 第一遍 A：显式页声明
	for _, p := range in.Pages {
		if strings.TrimSpace(p.ID) == "" {
			return nil, fmt.Errorf("page with empty id")
		}
		if p.Layer < 0 || p.Layer > LayerCount {
			return nil, fmt.Errorf("page %q layer %d out of range 1..%d", p.ID, p.Layer, LayerCount)
		}
		if _, dup := c.pageByID[p.ID]; dup {
			c.diag("DUPLICATE_PAGE", fmt.Sprintf("页 %q 重复声明，保留首次声明", p.ID))
			continue
		}
		w := true
		if p.Withdrawable != nil {
			w = *p.Withdrawable
		}
		c.pageByID[p.ID] = len(c.Pages)
		c.Pages = append(c.Pages, &Page{ID: p.ID, Index: len(c.Pages), Layer: p.Layer, Withdrawable: w})
	}

	// 第一遍 B：记录 ID 去重与基础校验。改名计数全局进行，
	// 保证记录 ID 在整个案例内唯一（验证器以记录 ID 为主键）。
	seenRecID := map[string]int{}
	var raws []rawNorm
	for ord, r := range in.Records {
		if r.Layer < 1 || r.Layer > LayerCount {
			return nil, fmt.Errorf("record %q layer %d out of range 1..%d", r.ID, r.Layer, LayerCount)
		}
		if strings.TrimSpace(r.Material) == "" {
			return nil, fmt.Errorf("record at ordinal %d has empty material", ord)
		}
		id := r.ID
		if strings.TrimSpace(id) == "" {
			id = fmt.Sprintf("REC#%d", ord)
			c.diag("DUPLICATE_RECORD_ID", fmt.Sprintf("第 %d 条记录缺省 ID，分配为 %q", ord, id))
		}
		if n := seenRecID[id]; n > 0 {
			newID := fmt.Sprintf("%s#%d", id, n+1)
			c.diag("DUPLICATE_RECORD_ID", fmt.Sprintf("记录 ID %q 第 %d 次出现，改写为 %q", id, n+1, newID))
			seenRecID[id] = n + 1
			id = newID
		} else {
			seenRecID[id] = 1
		}
		raws = append(raws, rawNorm{id: id, layer: r.Layer, material: r.Material, pageIDs: r.Pages})
	}

	// 记录按 (材料 ID, 记录 ID) 稳定排序，保证全部输出确定性。
	sort.SliceStable(raws, func(i, j int) bool {
		if raws[i].material != raws[j].material {
			return raws[i].material < raws[j].material
		}
		return raws[i].id < raws[j].id
	})

	// 第一遍 C：页引用去重、未知页登记（先确定完整页空间，再建位向量）。
	type planned struct {
		raw     rawNorm
		ordered []string // 去重后保持首次出现顺序
	}
	var plannedRecs []planned
	for _, r := range raws {
		pageSet := map[string]bool{}
		var ordered []string
		dupSeen := map[string]bool{}
		for _, pid := range r.pageIDs {
			if strings.TrimSpace(pid) == "" {
				return nil, fmt.Errorf("record %q references empty page id", r.id)
			}
			if pageSet[pid] {
				if !dupSeen[pid] {
					c.diag("DUPLICATE_PAGE_INDEX", fmt.Sprintf("记录 %q 内页 %q 重复索引，已去重", r.id, pid))
					dupSeen[pid] = true
				}
				continue
			}
			pageSet[pid] = true
			ordered = append(ordered, pid)
		}
		if len(ordered) == 0 {
			return nil, fmt.Errorf("record %q has no pages", r.id)
		}
		for _, pid := range ordered {
			if _, ok := c.pageByID[pid]; !ok {
				c.pageByID[pid] = len(c.Pages)
				c.Pages = append(c.Pages, &Page{ID: pid, Index: len(c.Pages), Withdrawable: true})
				c.diag("UNKNOWN_PAGE_AUTOREGISTERED", fmt.Sprintf("记录 %q 引用未知页 %q，自动登记为可撤回页", r.id, pid))
			}
		}
		plannedRecs = append(plannedRecs, planned{raw: r, ordered: ordered})
	}

	// 第二遍：折叠同材料同页集合记录，构建最终记录与材料。
	recordKeySeen := map[string]map[string]bool{}
	for _, p := range plannedRecs {
		r := p.raw
		ordered := append([]string(nil), p.ordered...)
		sort.Strings(ordered)
		key := strings.Join(ordered, "|")
		if recordKeySeen[r.material] == nil {
			recordKeySeen[r.material] = map[string]bool{}
		}
		if recordKeySeen[r.material][key] {
			c.diag("REDUNDANT_RECORD", fmt.Sprintf("材料 %q 下记录 %q 与既有记录页集合完全相同，已折叠", r.material, r.id))
			continue
		}
		recordKeySeen[r.material][key] = true

		if _, ok := c.matByID[r.material]; !ok {
			c.matByID[r.material] = len(c.Materials)
			c.Materials = append(c.Materials, &Material{Index: len(c.Materials), ID: r.material})
		}
		mi := c.matByID[r.material]
		rec := &Record{
			Index:      len(c.Records),
			ID:         r.id,
			Layer:      r.layer,
			Material:   mi,
			MaterialID: r.material,
			Pages:      newBitset(len(c.Pages)),
			PageIDs:    ordered,
		}
		for _, pid := range ordered {
			pi := c.pageByID[pid]
			rec.Pages.set(pi)
			pg := c.Pages[pi]
			pg.ReferencingRecords = append(pg.ReferencingRecords, rec.Index)
		}
		c.Materials[mi].Records = append(c.Materials[mi].Records, rec.Index)
		c.Records = append(c.Records, rec)
	}

	if len(c.Materials) == 0 {
		return nil, fmt.Errorf("no materials: at least one record is required")
	}

	// 跨层同页诊断与页层跨度。
	for _, pg := range c.Pages {
		layerSeen := map[int]bool{}
		for _, ri := range pg.ReferencingRecords {
			layerSeen[c.Records[ri].Layer] = true
		}
		var layers []int
		for l := range layerSeen {
			layers = append(layers, l)
		}
		sort.Ints(layers)
		pg.LayersSpanned = layers
		if len(layers) > 1 {
			c.diag("CROSS_LAYER_PAGE", fmt.Sprintf("页 %q 被跨层记录共用，层跨度 %v，撤回将同时影响这些层的路径", pg.ID, layers))
		}
	}

	// 诊断按 (code, detail) 排序，保证输出稳定。
	sort.SliceStable(c.Diagnostics, func(i, j int) bool {
		if c.Diagnostics[i].Code != c.Diagnostics[j].Code {
			return c.Diagnostics[i].Code < c.Diagnostics[j].Code
		}
		return c.Diagnostics[i].Detail < c.Diagnostics[j].Detail
	})
	return c, nil
}

// LoadInput 仅做 JSON 反序列化的薄封装，供 CLI 与测试共用同一输入形状。
func LoadInput(b []byte) (*Input, error) {
	var in Input
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, err
	}
	return &in, nil
}
