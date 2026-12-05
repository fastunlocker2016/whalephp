//go:build !desktop

package app

import (
	"context"
	"errors"
)

var errNativeDialogUnavailable = errors.New("native OS file dialog is only available inside the Wails desktop window; use the browser file picker or drag-and-drop instead")

func openNativeFileDialog(_ context.Context, _ string) ([]string, error) {
	return nil, errNativeDialogUnavailable
}
