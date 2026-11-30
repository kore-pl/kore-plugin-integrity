package boundary

// 异常输入边界（异常输入 / 非法参数 / malformed）——本文件覆盖 integrity 插件的输入面：
// 方法名域、params 形状、路径/说明/keep/摘要/cron/timeout 的精确上下限与非法拒绝。
//
// 所有拒绝都断言精确错误码，并且必须在任何扫描/落盘之前发生。

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-integrity/internal/integrity"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestInvalidInputMethodDomain 覆盖方法名域：只接受精确方法名，未知一律 E_NOTFOUND。
func TestInvalidInputMethodDomain(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	for _, method := range []string{"", "Baseline", "integrity.baseline", "baseline ", "restore.all"} {
		f.callErr(t, method, map[string]any{}, pluginapi.E_NOTFOUND)
	}
}

// TestInvalidInputParamsShape 覆盖 params 非对象与字段类型不符。
func TestInvalidInputParamsShape(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())

	cases := []struct {
		method string
		params any
	}{
		{"baseline", []string{"x"}},
		{"baseline", "not-object"},
		{"baseline", map[string]any{"paths": "not-array"}},
		{"check", map[string]any{"paths": 7}},
		{"verify_file", map[string]any{"path": 1}},
		{"schedule.set", map[string]any{"timeout_s": "soon"}},
	}
	for _, c := range cases {
		f.callErr(t, c.method, c.params, pluginapi.E_INVALID)
	}
}

// TestInvalidInputBaselineBounds 覆盖 baseline 的 paths/note/keep 边界。
func TestInvalidInputBaselineBounds(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	f.write(t, "a.txt", "a")

	// paths 必填。
	f.callErr(t, "baseline", map[string]any{}, pluginapi.E_INVALID)
	f.callErr(t, "baseline", map[string]any{"paths": []string{}}, pluginapi.E_INVALID)

	// paths 条数上限 256：256 放行（同一路径去重），257 拒绝。
	many := make([]string, 0, 257)
	for i := 0; i < 256; i++ {
		many = append(many, f.root)
	}
	out, perr := f.call("baseline", map[string]any{"paths": many})
	if perr != nil {
		t.Fatalf("256 条 paths 应放行，实际 %s：%s", perr.Code, perr.Message)
	}
	if got := asBaseline(t, out); got.Entries != 1 {
		t.Fatalf("同一路径应去重为 1 条，实际 %d", got.Entries)
	}
	many = append(many, f.root)
	f.callErr(t, "baseline", map[string]any{"paths": many}, pluginapi.E_INVALID)

	// note 上限 200：200 放行，201 拒绝；控制字符拒绝。
	exact := strings.Repeat("n", integrity.MaxNoteLen)
	if _, perr := f.call("baseline", map[string]any{"paths": []string{f.root}, "note": exact}); perr != nil {
		t.Fatalf("200 字符 note 应放行，实际 %s：%s", perr.Code, perr.Message)
	}
	f.callErr(t, "baseline", map[string]any{"paths": []string{f.root}, "note": exact + "x"}, pluginapi.E_INVALID)
	f.callErr(t, "baseline", map[string]any{"paths": []string{f.root}, "note": "bad\x01note"}, pluginapi.E_INVALID)

	// keep 边界 1..100。
	for _, keep := range []int{1, 100} {
		if _, perr := f.call("baseline", map[string]any{"paths": []string{f.root}, "keep": keep}); perr != nil {
			t.Fatalf("keep=%d 应放行，实际 %s：%s", keep, perr.Code, perr.Message)
		}
	}
	for _, keep := range []int{-1, 101} {
		f.callErr(t, "baseline", map[string]any{"paths": []string{f.root}, "keep": keep}, pluginapi.E_INVALID)
	}
}

// TestInvalidInputVerifyFile 覆盖 verify_file 的路径/摘要校验。
func TestInvalidInputVerifyFile(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	path := f.write(t, "data.txt", "integrity")
	digest := sha256Of(t, "integrity")

	f.callErr(t, "verify_file", map[string]any{"path": path}, pluginapi.E_INVALID)              // 缺摘要
	f.callErr(t, "verify_file", map[string]any{"expected_sha256": digest}, pluginapi.E_INVALID) // 缺路径
	f.callErr(t, "verify_file", map[string]any{"path": path, "expected_sha256": strings.Repeat("a", 63)}, pluginapi.E_INVALID)
	f.callErr(t, "verify_file", map[string]any{"path": path, "expected_sha256": strings.Repeat("z", 64)}, pluginapi.E_INVALID)
	f.callErr(t, "verify_file", map[string]any{"path": f.root, "expected_sha256": digest}, pluginapi.E_INVALID) // 目录
	f.callErr(t, "verify_file", map[string]any{"path": filepath.Join(f.root, "nope.txt"), "expected_sha256": digest}, pluginapi.E_NOTFOUND)

	// 摘要大小写归一：大写十六进制等价。
	out, perr := f.call("verify_file", map[string]any{"path": path, "expected_sha256": strings.ToUpper(digest)})
	if perr != nil {
		t.Fatalf("大写摘要应放行，实际 %s：%s", perr.Code, perr.Message)
	}
	result, ok := out.(integrity.VerifyFileResult)
	if !ok || !result.Match || result.ActualSHA256 != digest {
		t.Fatalf("大小写摘要应匹配：%+v", out)
	}
}

// TestInvalidInputScheduleBounds 覆盖 schedule.set 的 cron 与 timeout 边界。
func TestInvalidInputScheduleBounds(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	f.write(t, "a.txt", "a")

	for _, cron := range []string{"not a cron", "* * * *", "0 4 * * * *", "61 4 * * *"} {
		f.callErr(t, "schedule.set", map[string]any{"schedule": cron, "paths": []string{f.root}}, pluginapi.E_INVALID)
	}
	// schedule.set 在缺省 baseline_id 时要求已有基线（否则装一个每天失败的任务没有意义），
	// 因此先建基线，才能把本用例的判据收敛到 timeout 边界本身。
	if _, perr := f.call("baseline", map[string]any{"paths": []string{f.root}}); perr != nil {
		t.Fatalf("建立基线失败：%s %s", perr.Code, perr.Message)
	}
	// timeout 边界 1..3600：两侧放行，越界拒绝。
	for _, timeout := range []int{integrity.ScheduleMinTimeoutS, integrity.ScheduleMaxTimeoutS} {
		if _, perr := f.call("schedule.set", map[string]any{"timeout_s": timeout, "paths": []string{f.root}}); perr != nil {
			t.Fatalf("timeout=%d 应放行，实际 %s：%s", timeout, perr.Code, perr.Message)
		}
	}
	for _, timeout := range []int{-1, integrity.ScheduleMaxTimeoutS + 1} {
		f.callErr(t, "schedule.set", map[string]any{"timeout_s": timeout, "paths": []string{f.root}}, pluginapi.E_INVALID)
	}
	// exclude glob 非法在扫描前拒绝。
	f.callErr(t, "schedule.set", map[string]any{"paths": []string{f.root}, "exclude": []string{"["}}, pluginapi.E_INVALID)
	f.callErr(t, "baseline", map[string]any{"paths": []string{f.root}, "exclude": []string{"["}}, pluginapi.E_INVALID)
}

// TestInvalidInputRestoreID 覆盖 restore 的 baseline_id 形状校验。
func TestInvalidInputRestoreID(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())

	f.callErr(t, "restore", map[string]any{}, pluginapi.E_INVALID)
	for _, id := range []string{"../escape", "a/b", "a\\b", ".hidden", strings.Repeat("a", 129), "bad id"} {
		f.callErr(t, "restore", map[string]any{"baseline_id": id}, pluginapi.E_INVALID)
	}
	// 形状合法但不存在 → E_NOTFOUND（不是 E_INVALID）。
	f.callErr(t, "restore", map[string]any{"baseline_id": "baseline-20240101T000000.000000000Z"}, pluginapi.E_NOTFOUND)
}

// TestInvalidInputCheckWithoutBaseline 覆盖 check 在无基线时的 fail-closed。
func TestInvalidInputCheckWithoutBaseline(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	f.callErr(t, "check", map[string]any{}, pluginapi.E_NOTFOUND)
	f.callErr(t, "check", map[string]any{"baseline_id": "latest"}, pluginapi.E_NOTFOUND)
}
