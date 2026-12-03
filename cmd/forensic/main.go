// Command forensic 是隔离取证三层只读工作模型的验收工具（仅依赖 Go 标准库）。
//
// 用法：
//
//	forensic -in case.json [-report report.json] [-cert cert.json] [-verify-only]
//
// 默认执行求解、鲁棒性分析并输出报告与最优性证书；-verify-only 时仅对
// 已有证书做独立复验（调用 certverify，不经过求解器代码路径）。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"example.invalid/fixture46510/certverify"
	"example.invalid/fixture46510/forensic"
)

func main() {
	inPath := flag.String("in", "", "输入案例 JSON 路径")
	reportPath := flag.String("report", "", "人类可读报告输出路径（缺省打印到标准输出）")
	certPath := flag.String("cert", "", "最优性证书输出路径（缺省 <in>.cert.json）")
	verifyOnly := flag.Bool("verify-only", false, "仅独立复验 -cert 指向的证书，不运行求解器")
	flag.Parse()

	if *inPath == "" {
		fatal("必须用 -in 指定输入案例文件")
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		fatal("读取输入失败: %v", err)
	}

	if *verifyOnly {
		cp := *certPath
		if cp == "" {
			cp = defaultCertPath(*inPath)
		}
		certRaw, err := os.ReadFile(cp)
		if err != nil {
			fatal("读取证书失败: %v", err)
		}
		res, err := certverify.Verify(raw, certRaw)
		if err != nil {
			fatal("复验异常: %v", err)
		}
		for _, c := range res.Checks {
			fmt.Println(c)
		}
		for _, f := range res.Failures {
			fmt.Fprintln(os.Stderr, f)
		}
		if !res.OK {
			os.Exit(1)
		}
		fmt.Printf("证书独立复验通过：%d 项检查全部成立\n", len(res.Checks))
		return
	}

	in, err := forensic.LoadInput(raw)
	if err != nil {
		fatal("输入解析失败: %v", err)
	}
	c, err := forensic.Build(in)
	if err != nil {
		fatal("规范化失败: %v", err)
	}
	solve := c.Solve()
	reps := c.AnalyzeRobustness()
	impacts := c.WithdrawalImpacts()
	cert, err := c.BuildCertificate(raw, solve, reps, impacts)
	if err != nil {
		fatal("证书生成失败: %v", err)
	}
	report := c.BuildReport(raw, solve, reps, cert)

	reportJSON := mustMarshalIndent(report)
	certJSON := mustMarshalIndent(cert)

	if *reportPath != "" {
		if err := os.WriteFile(*reportPath, reportJSON, 0o644); err != nil {
			fatal("写报告失败: %v", err)
		}
	} else {
		fmt.Println(string(reportJSON))
	}
	cp := *certPath
	if cp == "" {
		cp = defaultCertPath(*inPath)
	}
	if err := os.WriteFile(cp, certJSON, 0o644); err != nil {
		fatal("写证书失败: %v", err)
	}
	fmt.Fprintf(os.Stderr, "证书已写入 %s（证明类型 %s，最优常驻页数 %d，最优解 %d 个）\n",
		cp, cert.ProofKind, solve.OptimalSize, len(solve.Optima))

	// 生成后立即自复验：CLI 永远只交付能被独立验证器接受的证书。
	vr, err := certverify.Verify(raw, certJSON)
	if err != nil {
		fatal("自复验异常: %v", err)
	}
	if !vr.OK {
		for _, f := range vr.Failures {
			fmt.Fprintln(os.Stderr, f)
		}
		os.Exit(2)
	}
	fmt.Fprintf(os.Stderr, "自复验通过：%d 项独立检查全部成立\n", len(vr.Checks))
}

func defaultCertPath(in string) string {
	if strings.HasSuffix(in, ".json") {
		return strings.TrimSuffix(in, ".json") + ".cert.json"
	}
	return in + ".cert.json"
}

func mustMarshalIndent(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fatal("序列化失败: %v", err)
	}
	b = append(b, '\n')
	return b
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "forensic: "+format+"\n", args...)
	os.Exit(1)
}
