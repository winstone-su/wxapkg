//go:build darwin

package wechat

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkdirs(t *testing.T, root string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(p)), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
	}
}

func assertPaths(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("detected %d paths %v, want %d paths %v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("path[%d] = %q, want %q (all: %v)", i, got[i], want[i], got)
		}
	}
}

const (
	testContainer  = "Library/Containers/com.tencent.xinWeChat/Data"
	testV4Packages = testContainer + "/Documents/app_data/radium/Applet/packages"
	testAppletVer1 = "/81"
	testAppletVer2 = "/57"
	testV3Packages = testContainer + "/.wxapplet/packages"
)

// 测试用的 AppID 与账号 hash 一律在运行时拼接生成：
//  1. 仓库里不再出现形如 wx<16 位 hex> 的真实小程序 AppID，
//     避免被 GitHub secret scanning 的 Tencent WeChat API App ID 规则误报为泄露密钥；
//  2. 避免把本机真实使用过的小程序 AppID 提交进仓库。
var (
	testWxidOne     = "wx" + strings.Repeat("0", 15) + "1"
	testWxidTwo     = "wx" + strings.Repeat("0", 15) + "2"
	testUserHashOne = strings.Repeat("a", 32)
	testUserHashTwo = strings.Repeat("b", 32)
)

// 单账号 + 微信 v4：命中的就是官方布局
func TestDetectMacOSPathsV4SingleAccount(t *testing.T) {
	home := t.TempDir()
	mkdirs(t, home, testV4Packages+"/"+testWxidOne+testAppletVer1)

	result := detectMacOSPaths(home)

	assertPaths(t, result.Paths, []string{filepath.Join(home, filepath.FromSlash(testV4Packages))})
	if !strings.Contains(result.Logs, "微信 v4") {
		t.Fatalf("logs should mention v4 layout, got:\n%s", result.Logs)
	}
}

// 多账号：packages 位于 radium/users/<hash>/applet/packages
func TestDetectMacOSPathsV4MultiAccount(t *testing.T) {
	home := t.TempDir()
	userOnePackages := "Documents/app_data/radium/users/" + testUserHashOne + "/applet/packages"
	userTwoPackages := "Documents/app_data/radium/users/" + testUserHashTwo + "/applet/packages"
	mkdirs(t, home,
		testContainer+"/"+userOnePackages+"/"+testWxidOne+testAppletVer1,
		testContainer+"/"+userTwoPackages+"/"+testWxidTwo+testAppletVer2,
	)

	result := detectMacOSPaths(home)

	// 结果按路径字典序返回：a 开头的 hash 在 b 开头之前
	assertPaths(t, result.Paths, []string{
		filepath.Join(home, filepath.FromSlash(testContainer), filepath.FromSlash(userOnePackages)),
		filepath.Join(home, filepath.FromSlash(testContainer), filepath.FromSlash(userTwoPackages)),
	})
}

// 多账号 + 未列入固定路径表的层级（Applet/<hash>/packages）：靠兜底扫描命中
func TestDetectMacOSPathsV4UnknownMultiAccountLayout(t *testing.T) {
	home := t.TempDir()
	userOne := "Documents/app_data/radium/Applet/" + testUserHashOne + "/packages"
	mkdirs(t, home, testContainer+"/"+userOne+"/"+testWxidOne+testAppletVer1)

	result := detectMacOSPaths(home)

	assertPaths(t, result.Paths, []string{filepath.Join(home, filepath.FromSlash(testContainer), filepath.FromSlash(userOne))})
}

// 大小写不同（区分大小写的文件系统 / 不同微信构建版本）
func TestDetectMacOSPathsCaseInsensitiveLayout(t *testing.T) {
	home := t.TempDir()
	layout := "Documents/app_data/radium/applet/PACKAGES"
	mkdirs(t, home, testContainer+"/"+layout+"/"+testWxidOne+testAppletVer1)

	result := detectMacOSPaths(home)

	// 大小写不敏感的文件系统上 glob 可能返回 Applet/packages 的写法，指向同一目录即可
	if len(result.Paths) != 1 {
		t.Fatalf("detected %d paths %v, want exactly 1", len(result.Paths), result.Paths)
	}
	want := filepath.Join(home, filepath.FromSlash(testContainer), filepath.FromSlash(layout))
	if !strings.EqualFold(result.Paths[0], want) {
		t.Fatalf("path = %q, want %q", result.Paths[0], want)
	}
}

// 微信 v3 旧目录仍需兼容
func TestDetectMacOSPathsV3(t *testing.T) {
	home := t.TempDir()
	mkdirs(t, home, testV3Packages+"/"+testWxidOne+testAppletVer1)

	result := detectMacOSPaths(home)

	assertPaths(t, result.Paths, []string{filepath.Join(home, filepath.FromSlash(testV3Packages))})
}

// 同时安装 v3 与 v4 时都要返回，且 v4（当前版本）排在最前
func TestDetectMacOSPathsV3AndV4Order(t *testing.T) {
	home := t.TempDir()
	mkdirs(t, home, testV3Packages, testV4Packages)

	result := detectMacOSPaths(home)

	assertPaths(t, result.Paths, []string{
		filepath.Join(home, filepath.FromSlash(testV4Packages)),
		filepath.Join(home, filepath.FromSlash(testV3Packages)),
	})
}

// 小程序的 liteapp 缓存目录不能被误判为小程序目录
func TestDetectMacOSPathsIgnoresLiteAppPackages(t *testing.T) {
	home := t.TempDir()
	decoy := "Documents/app_data/radium/xworker/liteapp/local/packages"
	mkdirs(t, home, testContainer+"/"+decoy+"/wxalite046bd84e18b5ed15b1abe3390b5964bf")

	result := detectMacOSPaths(home)

	assertPaths(t, result.Paths, nil)
	if !strings.Contains(result.Logs, "【失败】") {
		t.Fatalf("logs should report failures, got:\n%s", result.Logs)
	}
}

// 未安装微信 / 未登录过：返回空列表并给出提示，而不是崩溃
func TestDetectMacOSPathsNoWeChat(t *testing.T) {
	home := t.TempDir()

	result := detectMacOSPaths(home)

	assertPaths(t, result.Paths, nil)
	if !strings.Contains(result.Logs, "未检测到微信容器") {
		t.Fatalf("logs should hint missing container, got:\n%s", result.Logs)
	}
}

// 同一账号下多版本版本目录只应产生一个 packages 路径（去重）
func TestDetectMacOSPathsDeduplicates(t *testing.T) {
	home := t.TempDir()
	mkdirs(t, home,
		testV4Packages+"/"+testWxidOne+testAppletVer1,
		testV4Packages+"/"+testWxidTwo+testAppletVer2,
	)

	result := detectMacOSPaths(home)

	assertPaths(t, result.Paths, []string{filepath.Join(home, filepath.FromSlash(testV4Packages))})
}
