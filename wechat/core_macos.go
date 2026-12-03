//go:build darwin

package wechat

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const macosWeChatBundleID = "com.tencent.xinWeChat"

// macosDiscoverMaxDepth 是兜底扫描的最大深度（相对扫描根目录）。
// 微信 v4 单账号为 radium/Applet/packages（深度 2），多账号为
// radium/users/<用户 hash>/applet/packages（深度 4），因此 5 层足够覆盖。
const macosDiscoverMaxDepth = 5

type macosPlatform struct{}

func newPlatform() platform { return &macosPlatform{} }

// macosAppletLayout 描述一种已知的小程序 packages 目录布局。
// rel 是相对微信沙盒容器 Data 目录的路径，允许 * 通配（用于多账号的用户 hash 目录）。
type macosAppletLayout struct {
	version string
	rel     string
}

// macosAppletLayouts 按优先级排列：v4 单账号 → v4 多账号 → v3 → v3 旧版。
// 这里只列固定路径，多账号等无法穷举的层级由 discoverMacOSAppletDirs 兜底。
var macosAppletLayouts = []macosAppletLayout{
	{version: "微信 v4 (4.x 版本)", rel: "Documents/app_data/radium/Applet/packages"},
	{version: "微信 v4 (4.x 版本) 多账号", rel: "Documents/app_data/radium/users/*/applet/packages"},
	{version: "微信 v4 (4.x 版本) 多账号", rel: "Documents/app_data/radium/users/*/Applet/packages"},
	{version: "微信 v3 (3.x 版本)", rel: ".wxapplet/packages"},
	{version: "微信 v3 (3.x 版本) 旧版", rel: "Library/Application Support/com.tencent.xinWeChat/2.0b4.0.9/*/Applet/packages"},
}

// macosDiscoverRoots 是兜底扫描的根目录（相对容器 Data 目录）。
// 微信登录多个账号后，packages 目录可能落在 users/<hash>/applet 等固定路径表覆盖不到的层级，
// 因此只要目录名为 packages 且 3 层以内存在名为 Applet/applet 的祖先，就认为命中。
var macosDiscoverRoots = []string{
	"Documents/app_data",
	".wxapplet",
	"Library/Application Support/com.tencent.xinWeChat",
}

func (m *macosPlatform) GetDefaultPaths() PathScanResult {
	userHomeDir, err := os.UserHomeDir()
	if err != nil {
		return PathScanResult{Logs: "获取用户目录失败: " + err.Error() + "\n"}
	}
	return detectMacOSPaths(userHomeDir)
}

// detectMacOSPaths 在给定用户目录下探测微信小程序 packages 目录。
// userHomeDir 作为参数传入，便于单元测试构造假的微信目录结构。
func detectMacOSPaths(userHomeDir string) PathScanResult {
	var b strings.Builder
	log := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	var paths []string
	seen := make(map[string]bool, 4)
	// add 追加一个目录；用 os.SameFile 去重，
	// 避免大小写不敏感的文件系统上 Applet/applet 两条路径指向同一目录
	add := func(dir string) bool {
		if dir == "" || seen[dir] {
			return false
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
		for _, existing := range paths {
			existingInfo, err := os.Stat(existing)
			if err != nil || !os.SameFile(info, existingInfo) {
				continue
			}
			seen[dir] = true
			return false
		}
		seen[dir] = true
		paths = append(paths, dir)
		return true
	}

	step := 1
	containers := macosWeChatContainers(userHomeDir)
	if len(containers) == 0 {
		log("%d. 【失败】检测微信沙盒容器 - 目录不存在\n   路径: %s", step,
			filepath.Join(userHomeDir, "Library", "Containers", macosWeChatBundleID))
		log("提示: 未检测到微信容器，请确认已安装并运行过微信；也可手动选择小程序目录")
		return PathScanResult{Paths: paths, Logs: b.String()}
	}
	log("%d. 【成功】检测微信沙盒容器 - 成功\n   数量: %d\n   路径: %s", step, len(containers), strings.Join(containers, ", "))
	step++

	for _, container := range containers {
		dataDir := filepath.Join(container, "Data")
		if !isDirectory(dataDir) {
			log("%d. 【失败】容器 Data 目录不存在\n   路径: %s", step, dataDir)
			step++
			continue
		}

		found := 0
		for _, layout := range macosAppletLayouts {
			pattern := filepath.Join(dataDir, filepath.FromSlash(layout.rel))
			matches, err := filepath.Glob(pattern)
			if err != nil || len(matches) == 0 {
				log("%d. 【失败】%s - 目录不存在\n   路径: %s", step, layout.version, pattern)
				step++
				continue
			}
			sort.Strings(matches)
			for _, match := range matches {
				if !add(match) {
					continue
				}
				log("%d. 【成功】%s\n   路径: %s", step, layout.version, match)
				step++
				found++
			}
		}

		// 兜底扫描：覆盖多账号等固定路径表未穷举到的层级
		for _, dir := range discoverMacOSAppletDirs(dataDir) {
			if !add(dir) {
				continue
			}
			log("%d. 【成功】扫描发现的小程序目录\n   路径: %s", step, dir)
			step++
			found++
		}

		if found == 0 {
			log("%d. 【失败】未在该容器中找到小程序目录\n   路径: %s\n   提示: 请在微信中打开过小程序后再检测，或手动选择目录", step, dataDir)
			step++
		}
	}

	if len(paths) == 0 {
		log("提示: 未自动检测到微信小程序目录，可手动选择（微信中打开过小程序后 packages 目录才会生成）")
	} else {
		log("共检测到 %d 个小程序目录", len(paths))
	}

	return PathScanResult{Paths: paths, Logs: b.String()}
}

// macosWeChatContainers 返回真正存放微信数据的沙盒容器目录，正式版容器排在最前。
// 用 com.tencent.xinWeChat* 通配是为了兼容共存版/内测版，同时用数据目录过滤掉
// WeChatMacShare 这类扩展容器。
func macosWeChatContainers(userHomeDir string) []string {
	containersDir := filepath.Join(userHomeDir, "Library", "Containers")
	primary := filepath.Join(containersDir, macosWeChatBundleID)

	matches, err := filepath.Glob(filepath.Join(containersDir, macosWeChatBundleID+"*"))
	if err != nil {
		matches = nil
	}

	var containers []string
	seen := make(map[string]bool, len(matches)+1)
	consider := func(dir string) {
		if dir == "" || seen[dir] || !isDirectory(filepath.Join(dir, "Data")) {
			return
		}
		seen[dir] = true
		containers = append(containers, dir)
	}

	consider(primary)
	sort.Strings(matches)
	for _, match := range matches {
		if !isDirectory(filepath.Join(match, "Data", "Documents", "app_data", "radium")) &&
			!isDirectory(filepath.Join(match, "Data", ".wxapplet")) {
			continue
		}
		consider(match)
	}
	return containers
}

// discoverMacOSAppletDirs 扫描容器 Data 目录，返回所有形如 .../Applet/.../packages 的目录。
func discoverMacOSAppletDirs(dataDir string) []string {
	var dirs []string
	for _, root := range macosDiscoverRoots {
		rootPath := filepath.Join(dataDir, filepath.FromSlash(root))
		if !isDirectory(rootPath) {
			continue
		}
		walkMacOSAppletPackages(rootPath, &dirs)
	}
	sort.Strings(dirs)
	return dirs
}

func walkMacOSAppletPackages(root string, out *[]string) {
	root = filepath.Clean(root)
	rootDepth := strings.Count(root, string(os.PathSeparator))
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			// 权限不足或目录失效时不中断整体扫描
			return nil
		}
		if path != root && strings.Count(path, string(os.PathSeparator))-rootDepth > macosDiscoverMaxDepth {
			return filepath.SkipDir
		}
		if path == root || !strings.EqualFold(d.Name(), "packages") {
			return nil
		}
		if hasAppletAncestor(path, root, 3) {
			*out = append(*out, path)
		}
		return nil
	})
}

// hasAppletAncestor 判断 dir 往上最多 maxLevels 层内是否存在名为 Applet/applet 的目录。
func hasAppletAncestor(dir, stopAt string, maxLevels int) bool {
	for level := 0; level < maxLevels; level++ {
		dir = filepath.Dir(dir)
		if dir == stopAt {
			return false
		}
		if dir == "." || dir == string(os.PathSeparator) {
			return false
		}
		if strings.EqualFold(filepath.Base(dir), "applet") {
			return true
		}
	}
	return false
}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
