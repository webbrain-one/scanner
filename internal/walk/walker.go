package walk

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

func Walk(root string, workers int, fn func(string)) {
	if workers < 1 {
		workers = 1
	}
	files := make(chan string, workers*4)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range files {
				fn(path)
			}
		}()
	}

	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch strings.ToLower(d.Name()) {
			case "vendor", "node_modules", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(p), ".php") {
			files <- p
		}
		return nil
	})
	close(files)
	wg.Wait()
}
