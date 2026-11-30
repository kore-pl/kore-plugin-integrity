package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/pengtang1024/kore-plugin-integrity/internal/integrity"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestScheduleSetZeroParamWriteIsNotInvalid 是 G-33 判据 A1（写操作零参数不得返回
// E_INVALID）的 in-process 回归证明。
//
// 为什么选 integrity.schedule.set：它是本插件唯一真正接受空参数对象的 system:admin
// 写方法。scheduleSetParams 的 5 个字段全部 omitempty，代码对缺省值有明确口径——
// schedule 缺省 = ScheduleDefaultCron（每天 04:00）、timeout_s 缺省 = 1800s、
// paths/exclude 为空 = 沿用最新基线的扫描根、baseline_id 空 = latest。也就是说
// "零参数"正是产品预设：生成一条默认每日扫描任务描述并原子落盘 <state>/schedule.json，
// 返回 saved=true 与可直接 POST 内核的 recommended_task。空参数不是畸形输入，
// 而是"预设优先、不填高级参数也能成功"的真实用户路径。
//
// 为什么不用 baseline / restore 做零参数断言：baseline 的 paths 与 restore 的
// baseline_id 都是不可约目标，插件不能替用户猜一个扫描根或快照 id；传 {} 返回
// E_INVALID「缺少必填字段」是正确的参数校验，强行让它成功反而制造"猜目标"的 UX 事故。
//
// 全程 fake 级替身：状态目录与扫描根都在 t.TempDir()，前置基线由同一 in-process
// dispatch 在 fake 根上建立；不读真实宿主文件、不执行命令、不联网、不需要 root（G-29）。
//
// 断言三件事：① dispatch() 真跑到写执行面（schedule.json 在隔离目录真实落盘，
// 且 schedule.get 回读计数为 1）；② 结果不是 E_INVALID；③ 返回确为默认预设任务描述。
func TestScheduleSetZeroParamWriteIsNotInvalid(t *testing.T) {
	root, stateDir := setupSandbox(t) // 既有 fake：t.TempDir() + 注入 KORE_* 环境变量
	if err := os.WriteFile(filepath.Join(root, "a.conf"), []byte("alpha\n"), 0o600); err != nil {
		t.Fatalf("写 fake 扫描文件失败: %v", err)
	}
	cfg := testConfig() // 读取 setupSandbox 注入的 fake stateDir / allowRoots

	// 前置：先在 fake 根上建立基线。schedule.set 契约是给已有基线安排定时复核；
	// 没有基线时返回 E_NOTFOUND 才是正确的，所以这里用同一 in-process 入口补齐前置。
	rootJSON, err := json.Marshal(root)
	if err != nil {
		t.Fatalf("序列化 fake 根失败: %v", err)
	}
	seedReq := &pluginapi.Request{
		Type: pluginapi.TypeRequest, ID: "zp-seed", ReqID: "zp-seed",
		Method: "integrity.baseline",
		Params: json.RawMessage(`{"paths":[` + string(rootJSON) + `]}`),
	}
	seedResp, shutdown := dispatch(seedReq, cfg, testLogger())
	if shutdown || seedResp == nil || seedResp.Error != nil {
		t.Fatalf("前置 fake 基线失败: resp=%+v shutdown=%v", seedResp, shutdown)
	}

	// A1 目标：零参数写操作 integrity.schedule.set {}（完全不传字段）。
	req := &pluginapi.Request{
		Type: pluginapi.TypeRequest, ID: "zp-schedule", ReqID: "zp-schedule",
		Method: "integrity.schedule.set", Params: json.RawMessage(`{}`),
	}
	resp, shutdown := dispatch(req, cfg, testLogger())
	if shutdown {
		t.Fatal("零参数写操作不应触发 kore.shutdown")
	}
	if resp == nil {
		t.Fatal("dispatch 返回 nil 响应")
	}
	if resp.Error != nil {
		if resp.Error.Code == pluginapi.E_INVALID {
			t.Fatalf("零参数写返回 E_INVALID（违反 G-33 A1）: %s", resp.Error.Message)
		}
		// A1 允许 success / E_NEED_ROOT / E_UNAVAILABLE / E_CONFIRM_REQUIRED；
		// 这里 fake 前置齐备，真实契约是成功，任何其它错误都说明执行面没走到。
		t.Fatalf("零参数写返回不允许的错误: code=%s message=%s", resp.Error.Code, resp.Error.Message)
	}

	var result integrity.ScheduleSetResult
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatalf("解析零参数写结果失败: %v (%s)", err, resp.Result)
	}
	if !result.Saved || result.ID != "integrity-scan" || result.Schedule != integrity.ScheduleDefaultCron {
		t.Fatalf("零参数写未返回默认预设任务描述: %+v", result)
	}
	if result.RecommendedTask.Method != "integrity.check" || result.RecommendedTask.Plugin != "integrity" {
		t.Fatalf("推荐任务目标不对: %+v", result.RecommendedTask)
	}
	if result.Created || result.TaskID != "" {
		t.Fatalf("插件不得假装已创建内核任务: created=%v task_id=%q", result.Created, result.TaskID)
	}

	// 执行平面确实被走到：任务描述原子落盘到隔离的 KORE_STATE_DIR（0600）。
	schedulePath := filepath.Join(stateDir, "schedule.json")
	info, err := os.Stat(schedulePath)
	if err != nil {
		t.Fatalf("零参数写未落盘到隔离 state 目录: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("schedule.json 权限=%o，期望 600", info.Mode().Perm())
	}

	// 回读：schedule.get 从同一 fake state 读到 1 条描述，证明不是空口 success。
	getReq := &pluginapi.Request{
		Type: pluginapi.TypeRequest, ID: "zp-get", ReqID: "zp-get",
		Method: "integrity.schedule.get", Params: json.RawMessage(`{}`),
	}
	getResp, shutdown := dispatch(getReq, cfg, testLogger())
	if shutdown || getResp == nil || getResp.Error != nil {
		t.Fatalf("回读 schedule.get 失败: resp=%+v shutdown=%v", getResp, shutdown)
	}
	var got integrity.ScheduleGetResult
	if err := json.Unmarshal(getResp.Result, &got); err != nil {
		t.Fatalf("解析 schedule.get 结果失败: %v (%s)", err, getResp.Result)
	}
	if got.Count != 1 || len(got.Records) != 1 || got.Records[0].Name != result.ID {
		t.Fatalf("回读任务描述条数/名称异常: %+v", got)
	}
}
