package signature

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"scanner/internal/loader"
	"scanner/internal/report"
)

/*
   可疑函数签名检测引擎（最终版）
   ✅ 改进：
     - 全文件扫描（支持跨行匹配）
     - 检测 str_rot13 + explode + $var($x) 混淆执行
     - 保留原有 rulelist / directMatchFunctions 逻辑
     - 自定义规则 (rule.json) 优先级最高
*/

// ---------------- 高级签名规则 ----------------
var signatureRuleList = []string{
	// 检测 eval / assert + base64_decode 混淆执行
	`(?is)@?\s*(eval|assert)\s*\(\s*base64_decode\s*\(`,

	// 检测 base64_decode($_POST/$_GET)
	`(?is)base64_decode\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\[.{0,30}\]\s*\)`,

	// 检测 system($var) / exec($cmd) / shell_exec($v)
	`(?i)(system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*\$[a-zA-Z_]\w*\s*\)`,

	// 检测 include($file) / require($path)
	`(?i)(include|require|include_once|require_once)\s*\(\s*\$[a-zA-Z_]\w*\s*\)`,

	// 检测 str_rot13 + explode + 动态函数调用 ($var($x))
	`(?is)str_rot13\s*\([^)]*\)[^$]*explode\s*\([^)]*\)[^$]*\$[a-zA-Z_]\w*\s*\([^)]*\)`,

	// 检测通用变量函数调用 $func(...)
	`(?is)\$[a-zA-Z_]\w*\s*\([^)]*\)`,
}

// ---------------- 原有规则 & 关键函数 ----------------
var (
	rulelist = []string{
		`(?is)@?\s*eval\s*\(\s*base64_decode\s*\(`,
		`(?is)@?\s*assert\s*\(\s*base64_decode\s*\(`,
		`(@?preg_replace.*\/e)`,
		`(@?(include|require)).*\$_(GET|POST|REQUEST)`,
		`(@?\$\w+\s*\(\s*\$_(GET|POST|REQUEST))`,
	}
	directMatchFunctions = []string{
		`@?\beval\s*\(`, `@?\bassert\s*\(`, `@?\bsystem\s*\(`, `@?\bexec\s*\(`,
		`@?\bshell_exec\s*\(`, `@?\bpassthru\s*\(`, `@?\binclude\s*\(`,
		`@?\brequire\s*\(`, `@?\bfopen\s*\(`, `@?\bfwrite\s*\(`,
		`@?\bfile_put_contents\s*\(`, `@?\bpreg_replace\s*\(`,
		`@?\bcreate_function\s*\(`,
	}
)

var compiledSignatures, compiledRules, compiledDirects []*regexp.Regexp

func init() {
	for _, s := range signatureRuleList {
		compiledSignatures = append(compiledSignatures, regexp.MustCompile(s))
	}
	for _, r := range rulelist {
		compiledRules = append(compiledRules, regexp.MustCompile(r))
	}
	for _, d := range directMatchFunctions {
		compiledDirects = append(compiledDirects, regexp.MustCompile(d))
	}
	fmt.Printf("🔧 已加载高级可疑规则: %d 条\n", len(compiledSignatures))
	fmt.Printf("🔧 已加载基础规则: %d 条\n", len(compiledRules))
	fmt.Printf("🔧 已加载危险函数关键字: %d 条\n", len(compiledDirects))
}

// ---------------- 工具函数 ----------------
func extractFuncName(line string) string {
	re := regexp.MustCompile(`@?\b([a-zA-Z_]\w*)\s*\(`)
	m := re.FindStringSubmatch(line)
	if len(m) >= 2 {
		return m[1]
	}
	return "未知函数"
}

// ---------------- 主扫描逻辑 ----------------
func Analyze(path string, rp *loader.RulePack) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	content := string(data)
	lines := strings.Split(content, "\n")

	// 1️⃣ 高级签名规则（全文件匹配）
	for _, re := range compiledSignatures {
		if re.MatchString(content) {
			report.AddSuspicious(path, 1, "signatureRuleList",
				"命中高级可疑模式",
				"潜在危险链路",
				"检测到跨行混淆或变量函数执行（str_rot13/base64_decode/$var 调用），请人工复核。")
			goto NEXT
		}
	}

	// 2️⃣ 自定义规则（rules.json）
	if rp != nil {
		for _, rr := range rp.RegexRules {
			if rr.Compiled().MatchString(content) {
				report.AddSuspicious(path, 1, rr.Sink,
					fmt.Sprintf("命中自定义规则 \"%s\"", rr.Name),
					fmt.Sprintf("$_%s[...] → %s()", strings.ToUpper(rr.Method), rr.Sink),
					rr.Advice)
				goto NEXT
			}
		}
	}

	// 3️⃣ 基础规则 + 高危函数扫描（逐行）
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}

		// 基础 rulelist
		for _, re := range compiledRules {
			if re.MatchString(line) {
				report.AddSuspicious(path, i+1, "rulelist",
					"匹配到内置高危特征模式",
					"潜在危险链路",
					"检测到基础可疑模式，请人工复核。")
				goto NEXT
			}
		}

		// 高危函数关键字
		for _, re := range compiledDirects {
			if re.MatchString(line) {
				fn := extractFuncName(line)
				if strings.EqualFold(fn, "preg_replace") && strings.Contains(line, "/e") {
					report.AddSuspicious(path, i+1, "preg_replace",
						"命中关键函数 \"preg_replace\" 且疑似 /e 修饰符",
						"$_GET[\"pattern\"] → preg_replace()",
						"人工复核；若含 /e 修饰符应移除或改用回调。")
				} else {
					report.AddSuspicious(path, i+1, fn,
						fmt.Sprintf("命中危险函数 \"%s\"", fn),
						fmt.Sprintf("潜在调用: %s()", fn),
						fmt.Sprintf("请人工确认 %s() 的输入是否安全。", fn))
				}
				goto NEXT
			}
		}
	}

NEXT:
	return
}
