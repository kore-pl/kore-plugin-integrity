package boundary

// 边界测试公共设施：临时状态目录 + 白名单扫描根 + 断言助手。
//
// integrity 的大部分边界是「路径词法」「符号链接二次归属」「扫描资源上限」，
// 因此这里用真实临时目录构造内侧/外侧样本，不依赖宿主任何固定路径。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-integrity/internal/integrity"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// fixture 是一次测试的隔离工作区：state 为插件状态目录，root 为白名单扫描根，
// outside 为白名单外的同级目录（用于逃逸/越权断言）。
type fixture struct {
	state   string
	root    string
	outside string
	svc     *integrity.Service
}

// newFixture 建立隔离工作区并构造 Service：sizeLimit 为 0 时用默认上限。
func newFixture(t *testing.T, limits integrity.Limits) *fixture {
	t.Helper()
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{stateDir, root, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("创建目录 %s 失败：%v", dir, err)
		}
	}
	return &fixture{
		state:   stateDir,
		root:    root,
		outside: outside,
		svc:     integrity.NewService(stateDir, []string{root}, limits),
	}
}

// write 在 root 下写文件（自动 mkdir -p）。
func (f *fixture) write(t *testing.T, rel, body string) string {
	t.Helper()
	path := filepath.Join(f.root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("创建父目录失败：%v", err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("写文件 %s 失败：%v", path, err)
	}
	return path
}

// call 调用 Service.Call；返回结果与结构化错误。
func (f *fixture) call(method string, params any) (any, *pluginapi.Error) {
	var raw json.RawMessage
	if params != nil {
		encoded, err := json.Marshal(params)
		if err != nil {
			return nil, &pluginapi.Error{Code: pluginapi.E_INTERNAL, Message: err.Error()}
		}
		raw = encoded
	}
	return f.svc.Call(method, raw)
}

// callErr 断言精确错误码。
func (f *fixture) callErr(t *testing.T, method string, params any, code string) *pluginapi.Error {
	t.Helper()
	out, perr := f.call(method, params)
	if perr == nil {
		t.Fatalf("期望 %s 返回 %s，实际成功：%+v", method, code, out)
	}
	if perr.Code != code {
		t.Fatalf("期望 %s 返回 %s，实际 %s：%s", method, code, perr.Code, perr.Message)
	}
	return perr
}

// asBaseline 把结果解到 BaselineResult。
func asBaseline(t *testing.T, out any) integrity.BaselineResult {
	t.Helper()
	value, ok := out.(integrity.BaselineResult)
	if !ok {
		t.Fatalf("结果类型不是 BaselineResult：%T", out)
	}
	return value
}

// asCheck 把结果解到 CheckResult。
func asCheck(t *testing.T, out any) integrity.CheckResult {
	t.Helper()
	value, ok := out.(integrity.CheckResult)
	if !ok {
		t.Fatalf("结果类型不是 CheckResult：%T", out)
	}
	return value
}

// asStatus 把结果解到 StatusResult。
func asStatus(t *testing.T, out any) integrity.StatusResult {
	t.Helper()
	value, ok := out.(integrity.StatusResult)
	if !ok {
		t.Fatalf("结果类型不是 StatusResult：%T", out)
	}
	return value
}

// sha256Of 返回已知内容的 sha256（用例里只比对十六进制长度/是否变化，不硬编码外部摘要）。
func sha256Of(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sha.txt")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("写摘要样本失败：%v", err)
	}
	allow := integrity.NewAllowlist(filepath.Dir(path), nil)
	scanner := integrity.NewScanner(allow, integrity.DefaultLimits())
	digest, _, perr := scanner.HashFile(path)
	if perr != nil {
		t.Fatalf("计算摘要失败：%s %s", perr.Code, perr.Message)
	}
	return digest
}

// containsWarning 判断 warning 列表里是否有包含 substr 的条目。
func containsWarning(warnings []string, substr string) bool {
	for _, warning := range warnings {
		if strings.Contains(warning, substr) {
			return true
		}
	}
	return false
}
