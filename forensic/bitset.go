// Package forensic 实现隔离取证三层只读工作模型的验收工具。
//
// 领域映射：
//   - 页(Page)：底层只读存储单位，页 ID 全局唯一；部分页为不可撤回（合法撤回之外）。
//   - 校验记录(Record)：某一工作层上的一条恢复路径，其可验真条件是所引用的全部页常驻。
//   - 封存材料(Material)：可由任一存活记录恢复的虚构封存材料。
//   - 常驻(Resident)：页未被撤回。一条记录存活当且仅当它引用的页全部常驻。
//   - 合法撤回：仅 Withdrawable=true 的页允许撤回；撤回是单点事件。
package forensic

import (
	"math/bits"
	"strconv"
	"strings"
)

// bitset 是固定页编号空间上的位向量，编号即 Case.Pages 的下标。
type bitset struct {
	w []uint64
}

func newBitset(n int) bitset {
	return bitset{w: make([]uint64, (n+63)/64)}
}

func (b bitset) set(i int)      { b.w[i>>6] |= 1 << uint(i&63) }
func (b bitset) get(i int) bool { return b.w[i>>6]&(1<<uint(i&63)) != 0 }
func (b bitset) clear(i int)    { b.w[i>>6] &^= 1 << uint(i&63) }

// intersects 报告两个位向量是否有公共置位。
func (b bitset) intersects(o bitset) bool {
	for i := range b.w {
		if b.w[i]&o.w[i] != 0 {
			return true
		}
	}
	return false
}

// subsetOf 报告 b 是否为 o 的子集。
func (b bitset) subsetOf(o bitset) bool {
	for i := range b.w {
		if b.w[i]&^o.w[i] != 0 {
			return false
		}
	}
	return true
}

func (b bitset) count() int {
	n := 0
	for _, x := range b.w {
		n += bits.OnesCount64(x)
	}
	return n
}

func (b bitset) clone() bitset {
	c := bitset{w: make([]uint64, len(b.w))}
	copy(c.w, b.w)
	return c
}

// members 按升序返回全部置位下标。
func (b bitset) members() []int {
	var out []int
	for i, x := range b.w {
		for x != 0 {
			k := bits.TrailingZeros64(x)
			out = append(out, i*64+k)
			x &= x - 1
		}
	}
	return out
}

// key 返回位向量的确定性字符串键，用于集合去重。
func bitsetKey(b bitset) string {
	var sb strings.Builder
	for i, x := range b.w {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(strconv.FormatUint(x, 16))
	}
	return sb.String()
}
