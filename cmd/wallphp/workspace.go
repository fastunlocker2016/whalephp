package main

import (
	"os"
	"path/filepath"
)

// resolveWorkspaceRoot locates the WALLPHP repository root containing skill packs
// so double-clicking bin/wallphp.exe (or bin/wallphp) from inside bin/ or from the
// repo root finds skills/ automatically. When launched standalone outside a checkout
// (for example from Downloads/), it falls back cleanly to the current directory.
func resolveWorkspaceRoot() string {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	exePath, _ := os.Executable()
	return resolveWorkspaceRootFrom(cwd, exePath)
}

func resolveWorkspaceRootFrom(cwd, exePath string) string {
	candidates := make([]string, 0, 4)
	if cwd != "" {
		candidates = append(candidates, cwd)
	}
	if exePath != "" {
		exeDir := filepath.Dir(exePath)
		candidates = append(candidates, exeDir, filepath.Dir(exeDir))
	}
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		if info, err := os.Stat(filepath.Join(dir, "skills")); err == nil && info.IsDir() {
			return dir
		}
	}
	if cwd != "" {
		return cwd
	}
	return "."
}
