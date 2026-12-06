package app

import (
	"github.com/fastunlocker2016/whalephp/internal/nativeengine"
)

// GetNativeEngineStatus inspects WALLPHP's first-party Rust encoder (wallphp-encoder)
// and native PHP Zend extension (wallphp_loader.so / php_wallphp.dll) without modifying disk.
func (a *DesktopApp) GetNativeEngineStatus() (nativeengine.Status, error) {
	ctx := a.baseContext()
	phpBin := a.cfg.DefaultPHPPath
	if a.bootstrapMgr != nil {
		if active := a.bootstrapMgr.ResolveActivePHPPath(ctx); active != "" {
			phpBin = active
		}
	}
	return nativeengine.Discover(ctx, a.repoRoot, phpBin), nil
}

// RunLiveNativeProtectionDemo encrypts a multi-file PHP app using WALLPHP's own Rust
// wallphp-encoder (WPHP01), executes it live under real PHP CLI and a real PHP HTTP Server
// loaded with WALLPHP's compiled wallphp_loader Zend extension, and proves 6/6 fail-closed checks.
func (a *DesktopApp) RunLiveNativeProtectionDemo() (nativeengine.LiveNativeDemoResult, error) {
	ctx := a.baseContext()
	phpBin := a.cfg.DefaultPHPPath
	if a.bootstrapMgr != nil {
		if active := a.bootstrapMgr.ResolveActivePHPPath(ctx); active != "" {
			phpBin = active
		}
	}
	return nativeengine.RunLiveNativeDemo(ctx, a.repoRoot, phpBin)
}
