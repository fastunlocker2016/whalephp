package skills

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	// MaxAgentSkillLines is the maximum allowed line count for an agentskills.io SKILL.md file.
	MaxAgentSkillLines = 500
	// maxAgentSkillBytes bounds SKILL.md reads to prevent memory abuse.
	maxAgentSkillBytes int64 = 512 * 1024
)

var (
	// ErrInvalidAgentSkill indicates a Workspace Agent Skill failed agentskills.io validation.
	ErrInvalidAgentSkill = errors.New("skills: invalid workspace agent skill")

	reAgentSkillName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

// AgentSkill represents validated metadata for an agentskills.io Workspace Agent Skill.
type AgentSkill struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	License       string `json:"license,omitempty"`
	Compatibility string `json:"compatibility,omitempty"`
	Dir           string `json:"dir"`
	SkillFile     string `json:"skill_file"`
	LineCount     int    `json:"line_count"`
}

// ValidateAgentSkillDir validates an agentskills.io skill directory:
//   - SKILL.md exists as a regular non-symlink file inside dir.
//   - YAML frontmatter is present and well-formed.
//   - name matches ^[a-z0-9]+(-[a-z0-9]+)*$ and equals the directory basename.
//   - description is non-empty.
//   - total line count is <= 500 lines.
func ValidateAgentSkillDir(dir string) (AgentSkill, error) {
	if strings.TrimSpace(dir) == "" {
		return AgentSkill{}, fmt.Errorf("%w: directory path is empty", ErrInvalidAgentSkill)
	}
	if strings.ContainsRune(dir, '\x00') {
		return AgentSkill{}, fmt.Errorf("%w: directory path contains NUL byte", ErrInvalidAgentSkill)
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return AgentSkill{}, fmt.Errorf("%w: resolve directory: %v", ErrInvalidAgentSkill, err)
	}
	dirInfo, err := os.Lstat(absDir)
	if err != nil {
		return AgentSkill{}, fmt.Errorf("%w: stat directory: %v", ErrInvalidAgentSkill, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return AgentSkill{}, fmt.Errorf("%w: skill directory must not be a symlink", ErrInvalidAgentSkill)
	}
	if !dirInfo.IsDir() {
		return AgentSkill{}, fmt.Errorf("%w: path is not a directory", ErrInvalidAgentSkill)
	}

	folderName := filepath.Base(absDir)
	skillPath := filepath.Join(absDir, "SKILL.md")

	fileInfo, err := os.Lstat(skillPath)
	if err != nil {
		return AgentSkill{}, fmt.Errorf("%w: SKILL.md missing: %v", ErrInvalidAgentSkill, err)
	}
	if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
		return AgentSkill{}, fmt.Errorf("%w: SKILL.md must be a regular non-symlink file", ErrInvalidAgentSkill)
	}
	if fileInfo.Size() > maxAgentSkillBytes {
		return AgentSkill{}, fmt.Errorf("%w: SKILL.md exceeds max size (%d bytes)", ErrInvalidAgentSkill, maxAgentSkillBytes)
	}

	raw, err := readBoundedFile(skillPath, maxAgentSkillBytes)
	if err != nil {
		return AgentSkill{}, fmt.Errorf("%w: read SKILL.md: %v", ErrInvalidAgentSkill, err)
	}
	if bytes.IndexByte(raw, 0x00) >= 0 {
		return AgentSkill{}, fmt.Errorf("%w: SKILL.md contains NUL byte", ErrInvalidAgentSkill)
	}

	lines := splitLines(string(raw))
	if len(lines) > MaxAgentSkillLines {
		return AgentSkill{}, fmt.Errorf("%w: SKILL.md exceeds %d lines (got %d)", ErrInvalidAgentSkill, MaxAgentSkillLines, len(lines))
	}

	fields, err := parseYAMLFrontmatter(lines)
	if err != nil {
		return AgentSkill{}, fmt.Errorf("%w: %v", ErrInvalidAgentSkill, err)
	}

	name := strings.TrimSpace(fields["name"])
	if !reAgentSkillName.MatchString(name) {
		return AgentSkill{}, fmt.Errorf("%w: frontmatter name %q does not match ^[a-z0-9]+(-[a-z0-9]+)*$", ErrInvalidAgentSkill, name)
	}
	if name != folderName {
		return AgentSkill{}, fmt.Errorf("%w: frontmatter name %q does not match folder name %q", ErrInvalidAgentSkill, name, folderName)
	}

	description := strings.TrimSpace(fields["description"])
	if description == "" {
		return AgentSkill{}, fmt.Errorf("%w: frontmatter description must be non-empty", ErrInvalidAgentSkill)
	}

	return AgentSkill{
		Name:          name,
		Description:   description,
		License:       strings.TrimSpace(fields["license"]),
		Compatibility: strings.TrimSpace(fields["compatibility"]),
		Dir:           absDir,
		SkillFile:     skillPath,
		LineCount:     len(lines),
	}, nil
}

// LoadAgentSkillsRoot scans rootDir (e.g. ".agents/skills") and validates every child skill directory.
func LoadAgentSkillsRoot(rootDir string) ([]AgentSkill, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve skills root: %v", ErrInvalidAgentSkill, err)
	}
	entries, err := os.ReadDir(absRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: read skills root: %v", ErrInvalidAgentSkill, err)
	}

	out := make([]AgentSkill, 0, len(entries))
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink rejected under skills root: %q", ErrInvalidAgentSkill, entry.Name())
		}
		if !entry.IsDir() {
			continue
		}
		skill, err := ValidateAgentSkillDir(filepath.Join(absRoot, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		out = append(out, skill)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func readBoundedFile(filePath string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds max size %d bytes", maxBytes)
	}
	return data, nil
}

func splitLines(content string) []string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	if content == "" {
		return nil
	}
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	lines := make([]string, 0, 64)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines
}

func parseYAMLFrontmatter(lines []string) (map[string]string, error) {
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return nil, errors.New("missing opening YAML frontmatter delimiter '---'")
	}

	closingIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			closingIdx = i
			break
		}
	}
	if closingIdx == -1 {
		return nil, errors.New("missing closing YAML frontmatter delimiter '---'")
	}

	fields := make(map[string]string)
	var blockKey string
	var blockLines []string

	flushBlock := func() {
		if blockKey != "" {
			fields[blockKey] = strings.TrimSpace(strings.Join(blockLines, " "))
			blockKey = ""
			blockLines = nil
		}
	}

	for i := 1; i < closingIdx; i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if blockKey != "" {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				if trimmed != "" {
					blockLines = append(blockLines, trimmed)
				}
				continue
			}
			flushBlock()
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			// Nested YAML subkey (e.g. metadata:) ignored for top-level scalar fields.
			continue
		}

		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= 0 {
			return nil, fmt.Errorf("invalid YAML frontmatter line %d", i+1)
		}
		key := strings.TrimSpace(line[:colonIdx])
		val := strings.TrimSpace(line[colonIdx+1:])

		if val == "|" || val == ">" || val == "|-" || val == ">-" {
			blockKey = key
			blockLines = nil
			continue
		}
		fields[key] = unquoteYAMLScalar(val)
	}
	flushBlock()

	return fields, nil
}

func unquoteYAMLScalar(val string) string {
	if len(val) >= 2 {
		if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
			return val[1 : len(val)-1]
		}
	}
	return val
}
