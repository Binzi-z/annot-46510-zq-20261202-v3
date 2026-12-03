package forensic

// Report 是面向验收人员的人类可读总报告（机器可验证内容见 Certificate）。
type Report struct {
	CaseID          string            `json:"case_id"`
	InputDigest     string            `json:"input_digest"`
	PageCount       int               `json:"page_count"`
	RecordCount     int               `json:"record_count"`
	MaterialCount   int               `json:"material_count"`
	Capacity        int               `json:"capacity"`
	OptimalSize     int               `json:"optimal_size"`
	WithinCapacity  bool              `json:"within_capacity"`
	OptimalSets     [][]string        `json:"optimal_sets"`
	OptimaCount     int               `json:"optima_count"`
	OptimaTruncated bool              `json:"optima_truncated"`
	RobustMaterials []string          `json:"robust_materials"`
	Diagnostics     []Diagnostic      `json:"diagnostics"`
	MaterialReports []*MaterialReport `json:"material_reports"`
	LayerResidency  []LayerResidency  `json:"layer_residency"`
	ProofKind       string            `json:"proof_kind"`
	CertFile        string            `json:"cert_file,omitempty"`
}

// LayerResidency 按页归属层统计最优集（取全部最优集并集）的层分布。
type LayerResidency struct {
	Layer         int `json:"layer"` // 0 = 输入未声明层
	ResidentPages int `json:"resident_pages"`
	TotalPages    int `json:"total_pages"`
}

// BuildReport 汇总求解与分析结果。
func (c *Case) BuildReport(rawInput []byte, solve *SolveResult, reps []*MaterialReport, cert *Certificate) *Report {
	digest, _ := InputDigest(rawInput)
	r := &Report{
		CaseID:          c.ID,
		InputDigest:     digest,
		PageCount:       len(c.Pages),
		RecordCount:     len(c.Records),
		MaterialCount:   len(c.Materials),
		Capacity:        c.Capacity,
		OptimalSize:     solve.OptimalSize,
		WithinCapacity:  solve.WithinCapacity,
		OptimaCount:     len(solve.Optima),
		OptimaTruncated: solve.OptimaTruncated,
		RobustMaterials: RobustMaterials(reps),
		Diagnostics:     c.Diagnostics,
		MaterialReports: reps,
		ProofKind:       cert.ProofKind,
	}
	union := newBitset(len(c.Pages))
	for _, m := range solve.Optima {
		r.OptimalSets = append(r.OptimalSets, c.MaskIDs(m))
		for _, pi := range m.members() {
			union.set(pi)
		}
	}
	layerPages := map[int]int{}
	layerResident := map[int]int{}
	for pi, pg := range c.Pages {
		layerPages[pg.Layer]++
		if union.get(pi) {
			layerResident[pg.Layer]++
		}
	}
	for layer := 0; layer <= LayerCount; layer++ {
		r.LayerResidency = append(r.LayerResidency, LayerResidency{
			Layer:         layer,
			ResidentPages: layerResident[layer],
			TotalPages:    layerPages[layer],
		})
	}
	return r
}
