package boundary

// 资源耗尽边界（资源耗尽 / 扫描上限 / 截断）——本文件覆盖 integrity 的三道资源上限：
// 递归深度、条目数、单文件体积。超限必须**截断或跳过并留下 warning**，不允许静默
// 扩大扫描范围，也不允许把「没扫到」伪装成「没变化」；check 必须显式回报 Truncated。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-integrity/internal/integrity"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestResourceEntryLimitTruncates 断言条目上限触发截断：baseline 只收上限内的条目，
// 更小上限的 check 必须显式报 Truncated + 跳过计数，不能把少扫的文件当成「全部没变」。
func TestResourceEntryLimitTruncates(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.Limits{MaxEntries: 3})
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"} {
		f.write(t, name, name)
	}

	out, perr := f.call("baseline", map[string]any{"paths": []string{f.root}})
	if perr != nil {
		t.Fatalf("baseline 失败：%s %s", perr.Code, perr.Message)
	}
	baseline := asBaseline(t, out)
	if baseline.Entries != 3 {
		t.Fatalf("条目上限 3 应只收 3 条，实际 %d", baseline.Entries)
	}
	if !containsWarning(baseline.Warnings, "条目数达到上限 3") {
		t.Fatalf("缺少截断 warning，实际 warnings=%v", baseline.Warnings)
	}

	// 同一状态目录、更小上限的 check：扫描被截断，结论必须显式标注不完整。
	tight := integrity.NewService(f.state, []string{f.root}, integrity.Limits{MaxEntries: 2})
	checked, perr := tight.Call("check", nil)
	if perr != nil {
		t.Fatalf("check 失败：%s %s", perr.Code, perr.Message)
	}
	result := asCheck(t, checked)
	if !result.Truncated {
		t.Fatal("check 未标注 truncated：少扫的条目会被误读为「文件被删 / 没变化」")
	}
	if result.OK {
		t.Fatal("扫描被截断时不应判 OK")
	}
	if result.Summary.Skipped == 0 {
		t.Fatalf("截断应有跳过计数，实际 summary=%+v", result.Summary)
	}
	if len(result.Removed) != 1 || filepath.Base(result.Removed[0]) != "c.txt" {
		t.Fatalf("预期被截断而漏扫 c.txt（removed），实际 removed=%v", result.Removed)
	}
	if !containsWarning(result.Warnings, "条目数达到上限 2") {
		t.Fatalf("check 结果缺少截断 warning，实际 warnings=%v", result.Warnings)
	}
	if result.Summary.Unchanged != 2 {
		t.Fatalf("上限内应 2 条 unchanged，实际 %d", result.Summary.Unchanged)
	}
}

// TestResourceDepthLimitStopsDeepTree 断言递归深度上限：超深条目被跳过并记 warning，
// 上限内的普通文件仍正常入基线。
func TestResourceDepthLimitStopsDeepTree(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.Limits{MaxDepth: 1})
	f.write(t, "top.txt", "top")
	f.write(t, "a/b/deep.txt", "deep") // root(0) → a(1) → b(2)：b 已超上限 1

	out, perr := f.call("baseline", map[string]any{"paths": []string{f.root}})
	if perr != nil {
		t.Fatalf("baseline 失败：%s %s", perr.Code, perr.Message)
	}
	result := asBaseline(t, out)
	if result.Entries != 1 {
		t.Fatalf("深度上限 1 应只收 top.txt，实际 %d 条", result.Entries)
	}
	if result.TotalBytes != 3 {
		t.Fatalf("TotalBytes 应只计 top.txt 的 3 字节，实际 %d", result.TotalBytes)
	}
	if !containsWarning(result.Warnings, "达到递归深度上限 1") {
		t.Fatalf("缺少深度上限 warning，实际 warnings=%v", result.Warnings)
	}
}

// TestResourceFileSizeLimitSkipsLargeFile 断言单文件体积上限：扫描跳过超大文件并记
// warning；verify_file 对同一文件直接 E_INVALID，不能把被截断的摘要当成校验结果。
func TestResourceFileSizeLimitSkipsLargeFile(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.Limits{MaxFileBytes: 4})
	f.write(t, "small.txt", "1234")
	large := f.write(t, "large.txt", "12345")

	out, perr := f.call("baseline", map[string]any{"paths": []string{f.root}})
	if perr != nil {
		t.Fatalf("baseline 失败：%s %s", perr.Code, perr.Message)
	}
	result := asBaseline(t, out)
	if result.Entries != 1 || result.TotalBytes != 4 {
		t.Fatalf("体积上限 4 应只收 small.txt（1 条 / 4 字节），实际 entries=%d total=%d",
			result.Entries, result.TotalBytes)
	}
	if !containsWarning(result.Warnings, "文件超过 4 字节上限") {
		t.Fatalf("缺少体积上限 warning，实际 warnings=%v", result.Warnings)
	}

	digest := sha256Of(t, "12345")
	f.callErr(t, "verify_file", map[string]any{"path": large, "expected_sha256": digest}, pluginapi.E_INVALID)
}

// TestResourceExcludeKeepsScanBounded 断言 exclude 在扫描期生效：被排除文件不进入基线，
// 后续改动也不会被 check 误报为「基线内文件被修改」。
func TestResourceExcludeKeepsScanBounded(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	f.write(t, "keep.txt", "keep")
	drop := f.write(t, "drop.log", "log")

	out, perr := f.call("baseline", map[string]any{"paths": []string{f.root}, "exclude": []string{"*.log"}})
	if perr != nil {
		t.Fatalf("baseline 失败：%s %s", perr.Code, perr.Message)
	}
	result := asBaseline(t, out)
	if result.Entries != 1 {
		t.Fatalf("exclude *.log 后应只收 keep.txt 1 条，实际 %d", result.Entries)
	}

	if err := os.WriteFile(drop, []byte("changed"), 0o644); err != nil {
		t.Fatalf("改写被排除文件失败：%v", err)
	}
	checked, perr := f.call("check", map[string]any{})
	if perr != nil {
		t.Fatalf("check 失败：%s %s", perr.Code, perr.Message)
	}
	check := asCheck(t, checked)
	if !check.OK {
		t.Fatalf("被 exclude 的文件改动不应影响结论，实际 added=%v modified=%v removed=%v",
			check.Added, check.Modified, check.Removed)
	}
	if check.Summary.Unchanged != 1 {
		t.Fatalf("exclude 后应仍只有 1 条 unchanged，实际 %d", check.Summary.Unchanged)
	}
}

// TestResourceLimitZeroFallsBackToDefaults 断言零值 Limits 回退生产默认值（不会被当成
// 「上限 0」把整次扫描变成空结果）——这是资源上限归一化的边界。
func TestResourceLimitZeroFallsBackToDefaults(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.Limits{})
	f.write(t, "a.txt", "a")
	f.write(t, "nested/b.txt", "b")

	out, perr := f.call("baseline", map[string]any{"paths": []string{f.root}})
	if perr != nil {
		t.Fatalf("零值 Limits 应按默认上限工作，实际 %s：%s", perr.Code, perr.Message)
	}
	result := asBaseline(t, out)
	if result.Entries != 2 {
		t.Fatalf("零值 Limits 应收 2 条，实际 %d", result.Entries)
	}
	if len(result.Warnings) != 0 {
		t.Fatalf("零值 Limits 不应产生跳过 warning，实际 %v", result.Warnings)
	}
	if strings.TrimSpace(result.ID) == "" {
		t.Fatal("baseline 未返回快照 ID")
	}
}
