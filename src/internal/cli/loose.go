package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/sangehq/imprimatur/src/internal/artifact"
	gobuild "github.com/sangehq/imprimatur/src/internal/build"
	"github.com/sangehq/imprimatur/src/internal/contract"
)

// LooseManifest is the build manifest impr writes for files named on the
// command line, next to the impr-manifest.json it signs them into.
const LooseManifest = "impr-loose-manifest.json"

// noCommit stands for "not in a git work tree", for test and internal
// signatures only: a signature never claims a commit that does not exist.
var noCommit = strings.Repeat("0", 40)

// looseManifest turns `impr sign FILE...` into a manifest-bound run (design
// ID-10): every file must be under the signing root, the manifest binds them
// to HEAD's commit and tree, and the run then goes through the same checks as
// a manifest from a build stage. A release needs a clean git work tree;
// outside one, only test and internal purposes sign, against noCommit.
// Without --root the root is the files' deepest common folder, so the record
// lands beside them and never in the current folder, which may not be
// writable (owner decision, 2026-12-01). It returns the root it used.
func (a *App) looseManifest(ctx context.Context, p parsed) (path, commit, tree, root string, err error) {
	if p.str("root") != "" {
		root, err = filepath.Abs(p.str("root"))
	} else {
		root, err = commonDir(p.pos)
	}
	if err != nil {
		return "", "", "", "", err
	}
	type entry struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	var arts []entry
	seen := map[string]bool{}
	for _, f := range p.pos {
		abs, err := filepath.Abs(f)
		if err != nil {
			return "", "", "", "", err
		}
		rel, err := filepath.Rel(root, abs)
		if err != nil || strings.HasPrefix(rel, "..") {
			return "", "", "", "", contract.New(contract.Usage, "%s is not under the signing root %s", f, root).WithFix("impr sign FILE... --root DIR")
		}
		rel = filepath.ToSlash(rel)
		full, err := artifact.Resolve(root, rel)
		if err != nil {
			return "", "", "", "", contract.Wrap(contract.Usage, err, "cannot sign %s", f)
		}
		if seen[rel] {
			continue
		}
		seen[rel] = true
		sum, err := artifact.SHA256(full)
		if err != nil {
			return "", "", "", "", err
		}
		arts = append(arts, entry{Path: rel, SHA256: sum})
	}
	b := gobuild.Builder{Runner: a.host().Runner}
	commit, tree, dirty, gerr := b.TrackedCommit(ctx, root)
	switch {
	case gerr != nil && p.str("purpose") == "release":
		return "", "", "", "", contract.New(contract.SignFailed, "loose files are signed for a release only inside a git work tree; nothing was signed").
			WithDetails(gerr.Error())
	case gerr != nil:
		commit, tree = noCommit, noCommit
		a.say("sign      not a git work tree: the record names no commit")
	case dirty && p.str("purpose") == "release":
		return "", "", "", "", contract.New(contract.SignFailed, "the work tree has uncommitted changes, so a release signature would name the wrong commit; nothing was signed")
	}
	data, err := json.MarshalIndent(map[string]any{"schema": "sange.build-manifest/v1", "commit": commit, "tree": tree,
		"version": "", "artifacts": arts}, "", "  ")
	if err != nil {
		return "", "", "", "", err
	}
	path = filepath.Join(root, LooseManifest)
	if err := artifact.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		return "", "", "", "", err
	}
	return path, commit, tree, root, nil
}

// commonDir is the deepest folder holding every named file.
func commonDir(files []string) (string, error) {
	var dir string
	for i, f := range files {
		abs, err := filepath.Abs(f)
		if err != nil {
			return "", err
		}
		d := filepath.Dir(abs)
		if i == 0 {
			dir = d
			continue
		}
		for !within(dir, d) {
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return dir, nil
}

// within reports whether path is dir or below it.
func within(dir, path string) bool {
	r, err := filepath.Rel(dir, path)
	return err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
}
