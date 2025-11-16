package report

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// ------------------------------------------------------------
// 扫描结果报告引擎（最终优化版）
// ------------------------------------------------------------

type Finding struct {
	Level  string   // 高危 / 可疑
	File   string   // 文件路径
	Line   int      // 行号
	Sink   string   // 函数名
	Risk   string   // 风险类型
	Method string   // 来源类型
	Keys   []string // 来源参数名
	Chain  string   // 污染链路
	Clue   string   // 可疑线索
	Advice string   // 建议
}

var (
	findings    []Finding
	dedupe      = make(map[string]bool)
	projectRoot string
)

// 初始化报告
func InitDeduper(root string) {
	findings = []Finding{}
	dedupe = make(map[string]bool)
	projectRoot = filepath.Clean(root)
}

// 添加高危结果
func AddFinding(level, file string, line int, sink, risk, method string, keys []string, chain string) {
	if len(keys) == 0 {
		keys = []string{"_"}
	}
	keyid := fmt.Sprintf("%s:%d:%s:%s", file, line, sink, level)
	if dedupe[keyid] {
		return
	}
	dedupe[keyid] = true
	findings = append(findings, Finding{
		Level:  level,
		File:   file,
		Line:   line,
		Sink:   sink,
		Risk:   risk,
		Method: method,
		Keys:   keys,
		Chain:  chain,
	})
}

// 添加可疑结果（签名）
func AddSuspicious(file string, line int, sink, clue, trace, advice string) {
	keyid := fmt.Sprintf("%s:%d:%s:%s", file, line, sink, "可疑")
	if dedupe[keyid] {
		return
	}
	dedupe[keyid] = true
	findings = append(findings, Finding{
		Level:  "可疑",
		File:   file,
		Line:   line,
		Sink:   sink,
		Chain:  trace,
		Clue:   clue,
		Advice: advice,
	})
}

// 统一输出：高危在前，可疑在后
func FlushAll() {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Level != findings[j].Level {
			return findings[i].Level == "高危"
		}
		if findings[i].File == findings[j].File {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].File < findings[j].File
	})

	for _, f := range findings {
		if f.Level == "高危" {
			printHigh(f)
		} else {
			printSusp(f)
		}
	}

	fmt.Printf("\n📊 扫描完成：高危 %d 条，可疑 %d 条，总计 %d\n",
		count("高危"), count("可疑"), len(findings))
}

func count(level string) int {
	n := 0
	for _, f := range findings {
		if f.Level == level {
			n++
		}
	}
	return n
}

// ---------- 打印高危 ----------
func printHigh(f Finding) {
	prefix := "⚠️"
	payload := exampleValueByRisk(f.Risk)
	url := toWebURL(f.File)

	fmt.Printf("\n%s  [%s] %s\n", prefix, f.Level, f.File)
	fmt.Printf("行号: %d\n", f.Line)
	if strings.HasSuffix(f.Chain, f.Sink+"()") {
		fmt.Printf("链路: %s\n", f.Chain)
	} else {
		fmt.Printf("链路: %s → %s()\n", f.Chain, f.Sink)
	}
	fmt.Printf("命中高危函数: %s()\n", f.Sink)

	switch strings.ToUpper(f.Method) {
	case "GET":
		fmt.Printf("风险点: HTTP GET 参数 %q 可控\n", strings.Join(f.Keys, `", "`))
		fmt.Printf("访问路径: %s?%s=%s (GET)\n", url, f.Keys[0], payload)
	case "POST":
		fmt.Printf("风险点: HTTP POST 参数 %q 可控\n", strings.Join(f.Keys, `", "`))
		fmt.Printf("访问路径: %s  (POST)\n", url)
		fmt.Printf("POST 参数: %s=%s\n", f.Keys[0], payload)
	case "COOKIE":
		fmt.Printf("风险点: HTTP Cookie 参数 %q 可控\n", strings.Join(f.Keys, `", "`))
		fmt.Printf("访问路径: %s  (Cookie)\n", url)
		fmt.Printf("Cookie 参数: %s=%s\n", f.Keys[0], payload)
	case "REQUEST":
		fmt.Printf("风险点: HTTP REQUEST 参数 %q 可控\n", strings.Join(f.Keys, `", "`))
		fmt.Printf("访问路径: %s?%s=%s (GET/POST)\n", url, f.Keys[0], payload)
	default:
		fmt.Printf("风险点: 输入源可控 (%s[%q])\n", f.Method, strings.Join(f.Keys, `","`))
	}

	fmt.Printf("风险: %s\n", f.Risk)
	fmt.Printf("防护建议: %s\n", adviceForSink(f.Sink))
	fmt.Println(strings.Repeat("-", 60))
}

// ---------- 打印可疑 ----------
func printSusp(f Finding) {
	prefix := "❓"
	fmt.Printf("\n%s  [%s] %s\n", prefix, f.Level, f.File)
	fmt.Printf("行号: %d\n", f.Line)
	fmt.Printf("线索: %s\n", f.Clue)
	if reason := classifySuspiciousReason(f.Sink, f.Clue, f.Chain); reason != "" {
		fmt.Printf("可疑点: %s\n", reason)
	}
	fmt.Printf("可能链路: %s\n", f.Chain)
	fmt.Printf("建议: %s\n", f.Advice)
	fmt.Println(strings.Repeat("-", 60))
}

// ---------- 智能识别可疑点 ----------
func classifySuspiciousReason(sink, clue, trace string) string {
	sink = strings.ToLower(sink)
	switch {
	case strings.Contains(sink, "preg_replace"):
		return "正则替换 /e 可能导致代码执行"
	case strings.Contains(sink, "eval"):
		return "检测到 eval() 可能存在代码执行风险"
	case strings.Contains(sink, "system") || strings.Contains(sink, "exec") || strings.Contains(sink, "shell_exec"):
		return "检测到系统命令执行函数"
	case strings.Contains(sink, "include") || strings.Contains(sink, "require"):
		return "可能存在文件包含风险"
	case strings.Contains(sink, "base64_decode") || strings.Contains(trace, "base64"):
		return "检测到 base64 解码混淆代码，可疑隐藏执行逻辑"
	default:
		return ""
	}
}

// ---------- 辅助函数 ----------
func exampleValueByRisk(risk string) string {
	r := strings.ToLower(risk)
	switch {
	case strings.Contains(r, "代码执行"):
		return "system('whoami'); #仅供参考请根据实际情况"
	case strings.Contains(r, "命令"):
		return "whoami #仅供参考请根据实际情况"
	case strings.Contains(r, "文件包含"):
		return "/etc/passwd #仅供参考请根据实际情况"
	case strings.Contains(r, "写入"):
		return "content"
	case strings.Contains(r, "文件读取"):	
		return "/etc/passwd #仅供参考请根据实际情况"
	default:
		return "input"
	}
}

func toWebURL(absPath string) string {
	p := filepath.ToSlash(absPath)
	root := filepath.ToSlash(projectRoot)
	if root != "" && strings.HasPrefix(p, root) {
		p = strings.TrimPrefix(p, root)
	}
	p = strings.TrimPrefix(p, "/")
	segs := strings.Split(p, "/")
	if len(segs) >= 2 {
		p = segs[len(segs)-2] + "/" + segs[len(segs)-1]
	}
	return "http://目标地址/" + p
}

func adviceForSink(sink string) string {
	switch strings.ToLower(sink) {
	case "eval", "assert", "create_function":
		return "禁止直接执行用户输入，请使用模板引擎或白名单控制逻辑。"
	case "system", "exec", "shell_exec", "passthru":
		return "命令执行函数必须使用 escapeshellarg() 过滤或固定参数白名单。"
	case "include", "require", "include_once", "require_once":
		return "包含文件路径应在白名单目录内并经过 realpath 校验。"
	case "file_put_contents", "fopen", "fwrite", "fputs":
		return "文件操作前应验证路径，禁止写入或读取 Web 根目录文件。"
	default:
		return "请对用户输入严格过滤与验证，遵循最小权限原则。"
	}
}
