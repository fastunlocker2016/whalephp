//go:build desktop

package app

import (
	"context"
	"errors"
	"strings"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

var errNativeDialogUnavailable = errors.New("native OS file dialog is only available inside the Wails desktop window; use the browser file picker or drag-and-drop instead")

func openNativeFileDialog(ctx context.Context, mode string) (paths []string, err error) {
	if ctx == nil {
		return nil, errNativeDialogUnavailable
	}
	defer func() {
		if r := recover(); r != nil {
			paths = nil
			err = errNativeDialogUnavailable
		}
	}()

	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "directory", "folder":
		dir, dlgErr := wailsruntime.OpenDirectoryDialog(ctx, wailsruntime.OpenDialogOptions{
			Title: "Select PHP / Laravel Project Folder to Import & Encrypt",
		})
		if dlgErr != nil {
			return nil, dlgErr
		}
		if strings.TrimSpace(dir) == "" {
			return []string{}, nil
		}
		return []string{dir}, nil
	case "zip":
		file, dlgErr := wailsruntime.OpenFileDialog(ctx, wailsruntime.OpenDialogOptions{
			Title: "Select PHP / Laravel ZIP Archive to Import & Encrypt",
			Filters: []wailsruntime.FileFilter{
				{DisplayName: "ZIP Archives (*.zip)", Pattern: "*.zip"},
			},
		})
		if dlgErr != nil {
			return nil, dlgErr
		}
		if strings.TrimSpace(file) == "" {
			return []string{}, nil
		}
		return []string{file}, nil
	default:
		files, dlgErr := wailsruntime.OpenMultipleFilesDialog(ctx, wailsruntime.OpenDialogOptions{
			Title: "Select One or More PHP Files to Import & Encrypt",
			Filters: []wailsruntime.FileFilter{
				{DisplayName: "PHP Source & Archives (*.php;*.phtml;*.zip)", Pattern: "*.php;*.phtml;*.zip"},
				{DisplayName: "All Files (*.*)", Pattern: "*.*"},
			},
		})
		if dlgErr != nil {
			return nil, dlgErr
		}
		if files == nil {
			return []string{}, nil
		}
		return files, nil
	}
}
