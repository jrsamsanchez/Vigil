// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vigil_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEverySourceFileHasALicenseHeader matches Signalith's rule: each source
// file starts with the copyright and SPDX lines.
func TestEverySourceFileHasALicenseHeader(t *testing.T) {
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata" || d.Name() == "dist") {
			return filepath.SkipDir
		}
		switch filepath.Ext(p) {
		case ".go", ".js", ".css", ".sh", ".ps1", ".py":
		default:
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		head := string(b[:min(len(b), 400)])
		if !strings.Contains(head, "Copyright") || !strings.Contains(head, "SPDX-License-Identifier: Apache-2.0") {
			t.Errorf("%s: add the copyright and SPDX-License-Identifier: Apache-2.0 lines at the top", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
