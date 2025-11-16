package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"

	"scanner/internal/loader"
	"scanner/internal/report"
	"scanner/internal/signature"
	"scanner/internal/taint"
	"scanner/internal/walk"
)

func main() {
	var rulesPath string
	var workers int

	flag.StringVar(&rulesPath, "rules", "", "JSON 规则文件路径（可选）")
	flag.IntVar(&workers, "workers", runtime.NumCPU()*2, "并发 worker 数")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Printf("用法: %s [--rules rules.json] [--workers %d] <网站根目录>\n", os.Args[0], workers)
		os.Exit(1)
	}

	root := flag.Arg(0)
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		fmt.Println("❌ 网站根目录不存在或不可用：", root)
		os.Exit(1)
	}

	rp := loader.LoadRules(rulesPath)
	report.InitDeduper(root)
	fmt.Printf("🚀 开始扫描目录: %s (并发 %d)\n", root, workers)

	walk.Walk(root, workers, func(path string) {
	    signature.Analyze(path, rp)
	    taint.AnalyzeFile(path)  // ✅ 新函数名
	})


	report.FlushAll()
}
