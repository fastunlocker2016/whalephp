//go:build !linux || webkit2_41 || webkit2_40

package main

import (
	"fmt"
	"os"

	"github.com/fastunlocker2016/whalephp/frontend"
	"github.com/fastunlocker2016/whalephp/internal/app"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

func main() {
	desktopApp, err := app.NewDesktopApp(config.DefaultDesktopConfig(""), resolveWorkspaceRoot())
	if err != nil {
		fmt.Fprintf(os.Stderr, "WALLPHP desktop initialization failed: %v\n", err)
		os.Exit(1)
	}

	if err := wails.Run(&options.App{
		Title:     "WALLPHP — Secure Code Generation & Protection Platform",
		Width:     1280,
		Height:    820,
		MinWidth:  960,
		MinHeight: 640,
		AssetServer: &assetserver.Options{
			Assets: frontend.Assets,
		},
		OnStartup:  desktopApp.Startup,
		OnShutdown: desktopApp.Shutdown,
		Bind: []interface{}{
			desktopApp,
		},
	}); err != nil {
		fmt.Fprintf(os.Stderr, "WALLPHP desktop runtime error: %v\n", err)
		os.Exit(1)
	}
}
