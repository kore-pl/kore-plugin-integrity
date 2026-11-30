package boundary

// 并发边界（并发 / concurrency / race）——本文件覆盖 integrity 在同一 Service 被多
// goroutine 并发读、并发提交非法请求、以及多个实例各自独立状态时的行为：
// 只读结果一致、非法输入恒被拒绝且无落盘副作用、实例之间不串状态。
// 并发证据面：t.Parallel、go func、sync.WaitGroup 同时出现；-race 下必须零报告。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/pengtang1024/kore-plugin-integrity/internal/integrity"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestConcurrencyReadOnlyConsistency 并发调用 status / verify_file / baseline.list，
// 断言每个 goroutine 拿到一致的条目数、摘要与快照数（同一 Service 的只读面）。
func TestConcurrencyReadOnlyConsistency(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	path := f.write(t, "data.txt", "integrity")
	if _, perr := f.call("baseline", map[string]any{"paths": []string{f.root}}); perr != nil {
		t.Fatalf("准备基线失败：%s %s", perr.Code, perr.Message)
	}
	digest := sha256Of(t, "integrity")

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan string, workers*3)
	var mu sync.Mutex
	entries := make([]int, 0, workers)
	listCounts := make([]int, 0, workers)
	matches := 0

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()

			out, perr := f.call("status", nil)
			if perr != nil {
				errs <- fmt.Sprintf("worker %d status: %s %s", n, perr.Code, perr.Message)
				return
			}
			status, ok := out.(integrity.StatusResult)
			if !ok || !status.HasBaseline || status.Entries != 1 {
				errs <- fmt.Sprintf("worker %d status 结果异常：%+v", n, out)
				return
			}

			verified, perr := f.call("verify_file", map[string]any{"path": path, "expected_sha256": digest})
			if perr != nil {
				errs <- fmt.Sprintf("worker %d verify_file: %s %s", n, perr.Code, perr.Message)
				return
			}
			verify, ok := verified.(integrity.VerifyFileResult)
			if !ok || !verify.Match || verify.ActualSHA256 != digest {
				errs <- fmt.Sprintf("worker %d verify_file 结果异常：%+v", n, verified)
				return
			}

			listed, perr := f.call("baseline.list", map[string]any{})
			if perr != nil {
				errs <- fmt.Sprintf("worker %d baseline.list: %s %s", n, perr.Code, perr.Message)
				return
			}
			list, ok := listed.(integrity.BaselineListResult)
			if !ok || list.Count != 1 {
				errs <- fmt.Sprintf("worker %d baseline.list 结果异常：%+v", n, listed)
				return
			}

			mu.Lock()
			entries = append(entries, status.Entries)
			listCounts = append(listCounts, list.Count)
			matches++
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
	if matches != workers {
		t.Fatalf("并发只读应 %d 次全部成功，实际 %d", workers, matches)
	}
	for _, n := range entries {
		if n != 1 {
			t.Fatalf("并发 status 条目数不一致：%v", entries)
		}
	}
	for _, n := range listCounts {
		if n != 1 {
			t.Fatalf("并发 baseline.list 快照数不一致：%v", listCounts)
		}
	}
}

// TestConcurrencyInvalidInputsRejected 并发提交白名单外 / 非规范路径，断言全部
// E_INVALID，且状态目录没有留下任何基线文件（拒绝发生在扫描与落盘之前）。
func TestConcurrencyInvalidInputsRejected(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	bad := []string{
		"etc/passwd",
		filepath.Join(f.root, "..", "outside"),
		f.root + "/x\x01y",
		"",
	}

	const workers = 24
	var wg sync.WaitGroup
	var mu sync.Mutex
	denied := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, perr := f.call("baseline", map[string]any{"paths": []string{bad[n%len(bad)]}})
			mu.Lock()
			defer mu.Unlock()
			if perr != nil && perr.Code == pluginapi.E_INVALID {
				denied++
			}
		}(i)
	}
	wg.Wait()
	if denied != workers {
		t.Fatalf("并发非法输入应全部 E_INVALID，实际 %d/%d", denied, workers)
	}
	if _, err := os.Stat(filepath.Join(f.state, "baseline.json")); !os.IsNotExist(err) {
		t.Fatalf("并发非法请求不应落盘基线，stat err=%v", err)
	}
}

// TestConcurrencyIndependentStateIsolation 并发跑多个独立实例（各自 state / root 与
// 条目数），断言每个实例只看到自己的数据，不串状态、不互相覆盖。
func TestConcurrencyIndependentStateIsolation(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	const workers = 6

	type instance struct {
		state string
		root  string
		files int
	}
	instances := make([]instance, workers)
	for i := 0; i < workers; i++ {
		inst := instance{
			state: filepath.Join(base, fmt.Sprintf("state-%d", i)),
			root:  filepath.Join(base, fmt.Sprintf("root-%d", i)),
			files: i + 1,
		}
		for _, dir := range []string{inst.state, inst.root} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatalf("创建隔离目录失败：%v", err)
			}
		}
		for j := 0; j < inst.files; j++ {
			name := filepath.Join(inst.root, fmt.Sprintf("f-%d.txt", j))
			if err := os.WriteFile(name, []byte("x"), 0o644); err != nil {
				t.Fatalf("写隔离样本失败：%v", err)
			}
		}
		instances[i] = inst
	}

	var wg sync.WaitGroup
	errs := make(chan string, workers)
	counts := make([]int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			svc := integrity.NewService(instances[n].state, []string{instances[n].root}, integrity.DefaultLimits())
			params, err := json.Marshal(map[string]any{"paths": []string{instances[n].root}})
			if err != nil {
				errs <- fmt.Sprintf("worker %d 编码参数失败：%v", n, err)
				return
			}
			out, perr := svc.Call("baseline", json.RawMessage(params))
			if perr != nil {
				errs <- fmt.Sprintf("worker %d baseline: %s %s", n, perr.Code, perr.Message)
				return
			}
			result, ok := out.(integrity.BaselineResult)
			if !ok || result.Entries != instances[n].files {
				errs <- fmt.Sprintf("worker %d baseline 条目数异常：%+v（期望 %d）", n, out, instances[n].files)
				return
			}
			statusOut, perr := svc.Call("status", nil)
			if perr != nil {
				errs <- fmt.Sprintf("worker %d status: %s %s", n, perr.Code, perr.Message)
				return
			}
			status, ok := statusOut.(integrity.StatusResult)
			if !ok || status.Entries != instances[n].files {
				errs <- fmt.Sprintf("worker %d status 条目数异常：%+v（期望 %d）", n, statusOut, instances[n].files)
				return
			}
			counts[n] = status.Entries
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
	for i, count := range counts {
		if count != i+1 {
			t.Fatalf("实例 %d 串状态：status entries=%d，期望 %d", i, count, i+1)
		}
	}
}
