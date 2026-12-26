package ingest

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestSnapshotSkillFilesInclusionAndExclusion(t *testing.T) {
	repo := tempRoot(t)
	write(t, repo, "server.py", []byte("print('ok')\n"))
	write(t, repo, "SKILL.md", []byte("root skill\n"))
	write(t, repo, "skills/alpha/SKILL.md", []byte("alpha skill\n"))
	write(t, repo, "skills/alpha/README.md", []byte("not a skill\n"))
	write(t, repo, "skills/nested/beta/SKILL.md", []byte("beta skill\n"))
	write(t, repo, ".claude/skills/gamma/SKILL.md", []byte("gamma skill\n"))
	write(t, repo, ".claude/skills/gamma/notes.md", []byte("not a skill\n"))
	write(t, repo, ".claude/skills/gamma/helper.py", []byte("print('excluded')\n"))
	write(t, repo, ".claude/agents/agent.md", []byte("agent\n"))
	write(t, repo, ".claude/commands/command.md", []byte("command\n"))
	write(t, repo, ".claude/SKILL.md", []byte("wrong location\n"))
	write(t, repo, ".claude/settings.json", []byte("{}\n"))
	write(t, repo, "other/SKILL.md", []byte("not allowed\n"))
	write(t, repo, "docs/SKILL.md", []byte("excluded docs\n"))
	write(t, repo, "README.md", []byte("readme\n"))

	s := snapshot(t, repo)
	wantSkills := []string{
		".claude/skills/gamma/SKILL.md",
		"SKILL.md",
		"skills/alpha/SKILL.md",
		"skills/nested/beta/SKILL.md",
	}
	if !slices.Equal(s.SkillFiles, wantSkills) {
		t.Fatalf("SkillFiles = %v, want %v", s.SkillFiles, wantSkills)
	}
	if !slices.Equal(s.Files, []string{"server.py"}) || !slices.Equal(s.Languages, []string{model.LangPython}) {
		t.Fatalf("Files = %v, Languages = %v", s.Files, s.Languages)
	}
	if len(s.FilesSkipped) != 0 {
		t.Fatalf("FilesSkipped = %v, want none", s.FilesSkipped)
	}
	for _, path := range wantSkills {
		data, err := s.Root().ReadFile(path)
		if err != nil || !strings.HasSuffix(string(data), "skill\n") {
			t.Fatalf("snapshot skill %q = %q, %v", path, data, err)
		}
		if rel, ok := s.RepoRelPath(path); !ok || rel != path {
			t.Fatalf("RepoRelPath(%q) = (%q, %v)", path, rel, ok)
		}
	}
	for _, excluded := range []string{
		"skills/alpha/README.md",
		".claude/skills/gamma/notes.md",
		".claude/skills/gamma/helper.py",
		".claude/agents/agent.md",
		".claude/commands/command.md",
		".claude/SKILL.md",
		".claude/settings.json",
		"other/SKILL.md",
		"docs/SKILL.md",
		"README.md",
	} {
		if _, err := s.Root().Lstat(excluded); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("excluded path %q exists in snapshot: %v", excluded, err)
		}
	}
}

func TestSnapshotSkillSymlinksAreNotFollowed(t *testing.T) {
	outside := tempRoot(t)
	write(t, outside, "SKILL.md", []byte("outside skill\n"))
	write(t, outside, "skills/hidden/SKILL.md", []byte("hidden skill\n"))

	t.Run("root SKILL.md symlink skipped", func(t *testing.T) {
		repo := tempRoot(t)
		write(t, repo, "skills/real/SKILL.md", []byte("real\n"))
		if err := repo.Symlink(outside.Name()+"/SKILL.md", "SKILL.md"); err != nil {
			t.Fatal(err)
		}
		s := snapshot(t, repo)
		if !slices.Equal(s.SkillFiles, []string{"skills/real/SKILL.md"}) {
			t.Fatalf("SkillFiles = %v", s.SkillFiles)
		}
		wantSkips := []model.SkippedFile{{Path: "SKILL.md", Reason: model.Symlink}}
		if !slices.Equal(s.FilesSkipped, wantSkips) {
			t.Fatalf("FilesSkipped = %v, want %v", s.FilesSkipped, wantSkips)
		}
	})

	t.Run(".claude symlink silently ignored", func(t *testing.T) {
		repo := tempRoot(t)
		if err := repo.Symlink(outside.Name(), ".claude"); err != nil {
			t.Fatal(err)
		}
		s := snapshot(t, repo)
		if len(s.SkillFiles) != 0 || len(s.FilesSkipped) != 0 {
			t.Fatalf("SkillFiles = %v, FilesSkipped = %v", s.SkillFiles, s.FilesSkipped)
		}
	})

	t.Run(".claude/skills symlink ignored", func(t *testing.T) {
		repo := tempRoot(t)
		write(t, repo, ".claude/skills/real/SKILL.md", []byte("real\n"))
		if err := repo.Symlink(outside.Name()+"/skills/hidden", ".claude/skills/link"); err != nil {
			t.Fatal(err)
		}
		s := snapshot(t, repo)
		if !slices.Equal(s.SkillFiles, []string{".claude/skills/real/SKILL.md"}) {
			t.Fatalf("SkillFiles = %v", s.SkillFiles)
		}
		wantSkips := []model.SkippedFile{{Path: ".claude/skills/link", Reason: model.Symlink}}
		if !slices.Equal(s.FilesSkipped, wantSkips) {
			t.Fatalf("FilesSkipped = %v, want %v", s.FilesSkipped, wantSkips)
		}
	})

	t.Run(".claude SKILL.md symlink skipped", func(t *testing.T) {
		repo := tempRoot(t)
		write(t, repo, ".claude/skills/real/SKILL.md", []byte("real\n"))
		if err := repo.Symlink(outside.Name()+"/SKILL.md", ".claude/skills/real/link/SKILL.md"); err != nil {
			if err := repo.MkdirAll(".claude/skills/real/link", 0o700); err != nil {
				t.Fatal(err)
			}
			if err := repo.Symlink(outside.Name()+"/SKILL.md", ".claude/skills/real/link/SKILL.md"); err != nil {
				t.Fatal(err)
			}
		}
		s := snapshot(t, repo)
		if !slices.Equal(s.SkillFiles, []string{".claude/skills/real/SKILL.md"}) {
			t.Fatalf("SkillFiles = %v", s.SkillFiles)
		}
		wantSkips := []model.SkippedFile{{Path: ".claude/skills/real/link/SKILL.md", Reason: model.Symlink}}
		if !slices.Equal(s.FilesSkipped, wantSkips) {
			t.Fatalf("FilesSkipped = %v, want %v", s.FilesSkipped, wantSkips)
		}
	})

	t.Run("skills directory symlink skipped", func(t *testing.T) {
		repo := tempRoot(t)
		if err := repo.MkdirAll("skills", 0o700); err != nil {
			t.Fatal(err)
		}
		if err := repo.Symlink(outside.Name()+"/skills/hidden", "skills/link"); err != nil {
			t.Fatal(err)
		}
		s := snapshot(t, repo)
		if len(s.SkillFiles) != 0 {
			t.Fatalf("SkillFiles = %v", s.SkillFiles)
		}
		wantSkips := []model.SkippedFile{{Path: "skills/link", Reason: model.Symlink}}
		if !slices.Equal(s.FilesSkipped, wantSkips) {
			t.Fatalf("FilesSkipped = %v, want %v", s.FilesSkipped, wantSkips)
		}
	})
}

func TestSnapshotSkillSizeAndCountCaps(t *testing.T) {
	t.Run("size cap", func(t *testing.T) {
		repo := tempRoot(t)
		write(t, repo, "skills/big/SKILL.md", bytes.Repeat([]byte("a"), maxSkillFileBytes+1))
		write(t, repo, "skills/ok/SKILL.md", []byte("ok\n"))
		s := snapshot(t, repo)
		if !slices.Equal(s.SkillFiles, []string{"skills/ok/SKILL.md"}) {
			t.Fatalf("SkillFiles = %v", s.SkillFiles)
		}
		wantSkips := []model.SkippedFile{{Path: "skills/big/SKILL.md", Reason: model.SizeCap}}
		if !slices.Equal(s.FilesSkipped, wantSkips) {
			t.Fatalf("FilesSkipped = %v, want %v", s.FilesSkipped, wantSkips)
		}
	})

	t.Run("count cap", func(t *testing.T) {
		repo := tempRoot(t)
		for i := 0; i < maxSkillFiles+2; i++ {
			write(t, repo, fmt.Sprintf("skills/s%03d/SKILL.md", i), []byte(fmt.Sprintf("skill %d\n", i)))
		}
		s := snapshot(t, repo)
		if len(s.SkillFiles) != maxSkillFiles || s.SkillFiles[0] != "skills/s000/SKILL.md" ||
			s.SkillFiles[maxSkillFiles-1] != "skills/s255/SKILL.md" {
			t.Fatalf("SkillFiles count = %d, first=%q last=%q", len(s.SkillFiles), s.SkillFiles[0], s.SkillFiles[len(s.SkillFiles)-1])
		}
		wantSkips := []model.SkippedFile{
			{Path: "skills/s256/SKILL.md", Reason: model.CountCap},
			{Path: "skills/s257/SKILL.md", Reason: model.CountCap},
		}
		if !slices.Equal(s.FilesSkipped, wantSkips) {
			t.Fatalf("FilesSkipped = %v, want %v", s.FilesSkipped, wantSkips)
		}
	})

	t.Run("claude non-skill special entries stay silent", func(t *testing.T) {
		repo := tempRoot(t)
		write(t, repo, ".claude/agents/agent.md", []byte("ignored\n"))
		write(t, repo, ".claude/skills/real/SKILL.md", []byte("real\n"))
		if err := repo.Symlink("agents/agent.md", ".claude/agents/link.md"); err != nil {
			t.Fatal(err)
		}
		if err := repo.Symlink(outsidePathForTest(t), ".claude/skills/ignored.txt"); err != nil {
			t.Fatal(err)
		}
		s := snapshot(t, repo)
		if !slices.Equal(s.SkillFiles, []string{".claude/skills/real/SKILL.md"}) || len(s.FilesSkipped) != 0 {
			t.Fatalf("SkillFiles = %v, FilesSkipped = %v", s.SkillFiles, s.FilesSkipped)
		}
		if _, err := os.Lstat(s.Root().Name() + "/.claude/agents/agent.md"); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("excluded claude file exists: %v", err)
		}
	})
}

func outsidePathForTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/target", []byte("target"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir + "/target"
}
