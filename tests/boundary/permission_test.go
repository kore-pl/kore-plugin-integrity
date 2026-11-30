package boundary

// 权限边界（permission / 权限不足 / 白名单越权）——本文件覆盖 integrity 的路径白名单
// 与符号链接二次归属：白名单外路径、非规范路径、控制字符、指向白名单外的符号链接
// 必须在扫描 / 落盘之前被拒绝（fail-closed，不留基线副作用）；
// 目录内指向外部的符号链接在整根扫描中只能被跳过并记 warning，不能把外部文件带进基线。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-integrity/internal/integrity"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestPermissionRejectsPathsOutsideAllowlist 断言白名单外 / 非规范路径被精确拒绝，
// 且拒绝发生在扫描与落盘之前——状态目录不得出现 baseline.json。
func TestPermissionRejectsPathsOutsideAllowlist(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	secret := filepath.Join(f.outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o644); err != nil {
		t.Fatalf("写白名单外样本失败：%v", err)
	}

	bad := []string{
		"etc/passwd",                           // 相对路径
		filepath.Join(f.root, "..", "outside"), // 含 ..，非规范
		f.root + "/./sub",                      // 含 .，非规范
		f.root + "/bad\x01name",                // 控制字符
		secret,                                 // 白名单外但真实存在
	}
	digest := strings.Repeat("a", 64)
	for _, path := range bad {
		f.callErr(t, "baseline", map[string]any{"paths": []string{path}}, pluginapi.E_INVALID)
		f.callErr(t, "verify_file", map[string]any{"path": path, "expected_sha256": digest}, pluginapi.E_INVALID)
	}

	// fail-closed：全部拒绝必须发生在扫描/落盘之前。
	if _, err := os.Stat(filepath.Join(f.state, "baseline.json")); !os.IsNotExist(err) {
		t.Fatalf("非法路径不应产生基线文件，stat err=%v", err)
	}
	if entries, err := os.ReadDir(f.root); err == nil {
		for _, entry := range entries {
			if strings.Contains(entry.Name(), "sub") {
				t.Fatalf("非法路径不应在扫描根下产生任何目录：%s", entry.Name())
			}
		}
	}
}

// TestPermissionSymlinkEscapeDenied 断言指向白名单外的符号链接被二次归属拒绝：
// verify_file 直接 E_INVALID；整根 baseline 跳过该链接并留下可读 warning。
func TestPermissionSymlinkEscapeDenied(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	secret := filepath.Join(f.outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o644); err != nil {
		t.Fatalf("写白名单外样本失败：%v", err)
	}
	f.write(t, "inside.txt", "inside")
	escape := filepath.Join(f.root, "escape.txt")
	if err := os.Symlink(secret, escape); err != nil {
		t.Fatalf("创建逃逸符号链接失败：%v", err)
	}

	digest := sha256Of(t, "secret")
	f.callErr(t, "verify_file", map[string]any{"path": escape, "expected_sha256": digest}, pluginapi.E_INVALID)

	out, perr := f.call("baseline", map[string]any{"paths": []string{f.root}})
	if perr != nil {
		t.Fatalf("baseline 不应因单个逃逸链接失败，实际 %s：%s", perr.Code, perr.Message)
	}
	result := asBaseline(t, out)
	if result.Entries != 1 {
		t.Fatalf("逃逸链接不应进入基线，期望仅 inside.txt 1 条，实际 %d", result.Entries)
	}
	if !containsWarning(result.Warnings, "符号链接解析后越出白名单") {
		t.Fatalf("缺少逃逸 warning，实际 warnings=%v", result.Warnings)
	}
}

// TestPermissionSymlinkDirInsideNotFollowed 断言白名单内的符号链接目录不被跟随：
// 避免环与整棵树重复计入，且必须留下「不跟随」warning。
func TestPermissionSymlinkDirInsideNotFollowed(t *testing.T) {
	t.Parallel()
	f := newFixture(t, integrity.DefaultLimits())
	f.write(t, "real/a.txt", "a")
	if err := os.Symlink(filepath.Join(f.root, "real"), filepath.Join(f.root, "alias")); err != nil {
		t.Fatalf("创建符号链接目录失败：%v", err)
	}

	out, perr := f.call("baseline", map[string]any{"paths": []string{f.root}})
	if perr != nil {
		t.Fatalf("baseline 失败：%s %s", perr.Code, perr.Message)
	}
	result := asBaseline(t, out)
	if result.Entries != 1 {
		t.Fatalf("符号链接目录不应被跟随，期望 1 条，实际 %d", result.Entries)
	}
	if !containsWarning(result.Warnings, "跳过符号链接目录（不跟随）") {
		t.Fatalf("缺少不跟随 warning，实际 warnings=%v", result.Warnings)
	}
}

// TestPermissionStateDirUnsetFailsClosed 断言没有状态目录时所有落盘方法 fail-closed，
// 统一返回 E_INTERNAL，而不是静默成功或写到当前工作目录。
func TestPermissionStateDirUnsetFailsClosed(t *testing.T) {
	t.Parallel()
	svc := integrity.NewService("", nil, integrity.DefaultLimits())

	cases := []struct {
		method string
		params any
	}{
		{"baseline", map[string]any{"paths": []string{"/etc/hostname"}}},
		{"check", map[string]any{}},
		{"status", map[string]any{}},
		{"verify_file", map[string]any{"path": "/etc/hostname", "expected_sha256": strings.Repeat("a", 64)}},
		{"restore", map[string]any{"baseline_id": "baseline-20240101T000000.000000000Z"}},
		{"schedule.set", map[string]any{"paths": []string{"/etc/hostname"}}},
		{"schedule.get", map[string]any{}},
	}
	for _, c := range cases {
		var raw json.RawMessage
		encoded, err := json.Marshal(c.params)
		if err != nil {
			t.Fatalf("编码 %s 参数失败：%v", c.method, err)
		}
		raw = encoded
		if _, perr := svc.Call(c.method, raw); perr == nil || perr.Code != pluginapi.E_INTERNAL {
			t.Fatalf("%s 无状态目录应返回 E_INTERNAL，实际 %+v", c.method, perr)
		}
	}
}
