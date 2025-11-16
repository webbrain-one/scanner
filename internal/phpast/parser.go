package phpast

import (
	"fmt"
	"regexp"
	"strings"
)

/*
   PHP 轻量级解析器（Go 1.25 兼容最终版）
   - 支持 @ 前缀
   - 支持 'key' / "key" / 标识符键 / 变量键
   - 不使用反向引用，RE2 可编译
*/

var (
	// 赋值与调用
	ReAssign  = regexp.MustCompile(`^\s*\$([a-zA-Z_]\w*)\s*=\s*(.+);`)
	ReCall    = regexp.MustCompile(`([a-zA-Z_]\w*)\s*\(([^)]*)\)`)
	ReAnyCall = regexp.MustCompile(`@?([a-zA-Z_\$][\w$]*)\s*\(([^)]*)\)`)

	// 宽松匹配 $_XXX[...]（不在正则中硬取键名，后面用字符串截取）
	reSuper = regexp.MustCompile(`(?i)@?\$_(GET|POST|REQUEST|COOKIE)\s*\[[^]]*\]`)

	// 变量
	ReVar = regexp.MustCompile(`\$[a-zA-Z_]\w*`)
)

type Taint struct {
	Tainted, Sanitized bool
	Method, Key, Chain  string
	Keys                []string
}

type Scope map[string]Taint

// 识别超全局来源
func InferSource(s string) (bool, Taint) {
	m := reSuper.FindStringSubmatch(s)
	if len(m) == 0 {
		return false, Taint{}
	}
	method := strings.ToUpper(m[1])
	key := extractKeyName(s)
	if key == "" {
		key = "unknown"
	}
	chain := fmt.Sprintf("$_%s[\"%s\"]", method, key)
	return true, Taint{
		Tainted: true,
		Method:  method,
		Key:     key,
		Keys:    []string{key},
		Chain:   chain,
	}
}

// 表达式污点传播（保守）
func EvalExpr(expr string, sc Scope) Taint {
	expr = strings.TrimSpace(expr)

	// 1) 直接超全局
	if ok, t := InferSource(expr); ok {
		return t
	}
	// 2) 变量传播
	for _, v := range ReVar.FindAllString(expr, -1) {
		if t, ok := sc[v]; ok && t.Tainted {
			return t
		}
	}
	// 3) 字符串拼接传播
	if strings.Contains(expr, ".") {
		parts := strings.Split(expr, ".")
		var acc Taint
		for _, p := range parts {
			if t := EvalExpr(p, sc); t.Tainted {
				if !acc.Tainted {
					acc = t
				} else {
					acc.Keys = append(acc.Keys, t.Keys...)
				}
			}
		}
		if acc.Tainted {
			return acc
		}
	}
	return Taint{}
}

// 从 $_XXX[...] 里提取键名（兼容 'key' / "key" / 标识符 / 变量键）
func extractKeyName(s string) string {
	// 拿到第一个 [ ... ] 的内容
	lb := strings.Index(s, "[")
	rb := strings.LastIndex(s, "]")
	if lb == -1 || rb == -1 || rb <= lb {
		return ""
	}
	inner := strings.TrimSpace(s[lb+1 : rb])

	// 去掉包裹的引号
	if len(inner) >= 2 && ((inner[0] == '\'' && inner[len(inner)-1] == '\'') ||
		(inner[0] == '"' && inner[len(inner)-1] == '"')) {
		inner = inner[1 : len(inner)-1]
		return inner
	}
	// 变量键或无引号标识符键
	inner = strings.Trim(inner, "() ")
	if len(inner) > 64 {
		inner = inner[:64]
	}
	return inner
}
