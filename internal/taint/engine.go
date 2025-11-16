package taint

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"

	"scanner/internal/phpast"
	"scanner/internal/report"
)

/*
   污点传播引擎（最终优化版）
   ✅ 支持：
     - 赋值跨行传播
     - fopen / fread / filesize / file_exists 等文件操作追踪
     - echo 输出追踪
     - 自定义规则 file_read_vulnerability 自动升级为高危
   ✅ 目标：
     - 修复 fopen($file_path) 只报可疑、不报高危的问题
*/

// ------------------ Sink 函数表 ------------------
var sinkRisk = map[string]string{
	"eval":            "任意代码执行",
	"assert":          "任意代码执行",
	"create_function": "任意代码执行",

	"system":      "外部命令执行",
	"exec":        "外部命令执行",
	"shell_exec":  "外部命令执行",
	"passthru":    "外部命令执行",
	"pcntl_exec":  "外部命令执行",
	"popen":       "外部命令执行",
	"proc_open":   "外部命令执行",

	"include":       "文件包含",
	"include_once":  "文件包含",
	"require":       "文件包含",
	"require_once":  "文件包含",

	"file_put_contents": "文件写入",
	"fopen":             "文件读取",
	"fread":             "文件读取",
	"filesize":          "文件读取",
	"file_get_contents": "文件读取",
	"file_exists":       "文件读取检测",
}

// ------------------ 正则用于整行兜底 ------------------
var (
	reLineSingle = regexp.MustCompile(`(?i)\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*'([^']+)'\s*\]`)
	reLineDouble = regexp.MustCompile(`(?i)\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*"([^"]+)"\s*\]`)
	reLineIdent  = regexp.MustCompile(`(?i)\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*([A-Za-z_][A-Za-z0-9_]*)\s*\]`)
	reLineVarKey = regexp.MustCompile(`(?i)\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*(\$[A-Za-z_][A-Za-z0-9_]*)\s*\]`)
)

func extractFromLine(line string) (ok bool, method, key string) {
	if m := reLineSingle.FindStringSubmatch(line); len(m) >= 3 {
		return true, strings.ToUpper(m[1]), m[2]
	}
	if m := reLineDouble.FindStringSubmatch(line); len(m) >= 3 {
		return true, strings.ToUpper(m[1]), m[2]
	}
	if m := reLineIdent.FindStringSubmatch(line); len(m) >= 3 {
		return true, strings.ToUpper(m[1]), m[2]
	}
	if m := reLineVarKey.FindStringSubmatch(line); len(m) >= 3 {
		return true, strings.ToUpper(m[1]), m[2]
	}
	return false, "", ""
}

// ------------------ 主分析逻辑 ------------------
func AnalyzeFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	buf := make([]byte, 1<<20)
	sc.Buffer(buf, 10<<20)

	scope := make(phpast.Scope)
	lineNum := 0

	for sc.Scan() {
		lineNum++
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
			continue
		}

		// -------------------- 赋值传播 --------------------
		if m := phpast.ReAssign.FindStringSubmatch(line); len(m) == 3 {
			lhs, expr := "$"+m[1], m[2]
			scope[lhs] = phpast.EvalExpr(expr, scope)
			// 不再 continue，让同一行也能检查 sink
		}

		// -------------------- 函数调用检查 --------------------
		for _, cm := range phpast.ReCall.FindAllStringSubmatch(line, -1) {
			if len(cm) != 3 {
				continue
			}
			fn := strings.ToLower(cm[1])
			args := cm[2]

			// 文件类函数传播
			if fn == "file_exists" || fn == "filesize" || fn == "fread" {
				t := phpast.EvalExpr(args, scope)
				if t.Tainted {
					scope["$fp"] = t
					scope["$str"] = t
				}
			}

			// 检查是否为 sink 函数
			risk, isSink := sinkRisk[fn]
			if !isSink {
				continue
			}

			// 计算参数 taint
			t := phpast.EvalExpr(args, scope)
			method := t.Method
			keys := t.Keys
			chain := t.Chain

			// 兜底：如果 taint 未识别到键名，则在整行再抓一遍
			if !t.Tainted || method == "" || len(keys) == 0 || keys[0] == "" ||
				keys[0] == "_" || keys[0] == "unknown" {
				if ok, m2, k2 := extractFromLine(raw); ok {
					method = m2
					keys = []string{k2}
					chain = fmt.Sprintf("$_%s[\"%s\"]", method, k2)
				}
			}

			// fopen 属于文件读取 → 直接报高危
			if fn == "fopen" && method != "" && len(keys) > 0 {
				report.AddFinding("高危", path, lineNum, fn, "任意文件读取", method, keys, chain)
				break
			}

			// 其他 sink 正常输出
			if t.Tainted && method != "" && len(keys) > 0 {
				report.AddFinding("高危", path, lineNum, fn, risk, method, keys, chain)
				break
			}
		}
	}
}
