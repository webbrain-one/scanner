package loader

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
)

type RegexRule struct {
	Name, Pattern, Method, Sink, Risk, Advice, Payload string
	re                                                 *regexp.Regexp
}

type RulePack struct {
	RegexRules []RegexRule `json:"regex_rules"`
}

func (r *RegexRule) Compiled() *regexp.Regexp { return r.re }

func LoadRules(path string) *RulePack {
	if path == "" {
		fmt.Println("⚠️ 未提供 --rules，仅运行内置规则与 AST 污点分析。")
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("❌ 无法读取规则文件: %v\n", err)
		os.Exit(1)
	}
	var rp RulePack
	if err := json.Unmarshal(data, &rp); err != nil {
		fmt.Printf("❌ 解析规则文件失败: %v\n", err)
		os.Exit(1)
	}
	for i := range rp.RegexRules {
		rp.RegexRules[i].re = regexp.MustCompile(rp.RegexRules[i].Pattern)
	}
	fmt.Printf("✅ 已加载自定义规则: %d 条\n", len(rp.RegexRules))
	for _, r := range rp.RegexRules {
		fmt.Printf("   • %-24s (%s)\n", r.Name, r.Sink)
	}
	return &rp
}
