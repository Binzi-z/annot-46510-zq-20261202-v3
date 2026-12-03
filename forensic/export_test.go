package forensic

// SetEnumSubsetLimitForTest 临时替换穷举证书的页空间阈值，返回恢复函数。
// 仅在测试二进制中编译，生产代码路径仍使用 EnumSubsetLimit 常量。
func SetEnumSubsetLimitForTest(n int) func() {
	old := enumSubsetLimit
	enumSubsetLimit = n
	return func() { enumSubsetLimit = old }
}

// FeasibleByIndices 供外部测试包做朴素穷举：按下标构造常驻集并判定可行性。
func (c *Case) FeasibleByIndices(indices []int) bool {
	m := newBitset(len(c.Pages))
	for _, i := range indices {
		m.set(i)
	}
	return c.IsFeasible(m)
}

// PageIndexForTest 暴露页 ID 到下标的查询，仅供外部测试包断言。
func (c *Case) PageIndexForTest(id string) (int, bool) {
	i, ok := c.pageByID[id]
	return i, ok
}

// PageForTest 暴露页实体，仅供外部测试包断言。
func (c *Case) PageForTest(id string) (*Page, bool) {
	i, ok := c.pageByID[id]
	if !ok {
		return nil, false
	}
	return c.Pages[i], true
}
