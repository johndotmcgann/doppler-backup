package ci

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type workflowStep struct {
	Name string `yaml:"name"`
	Run  string `yaml:"run"`
}

type workflowJob struct {
	Steps []workflowStep `yaml:"steps"`
}

type workflow struct {
	Jobs map[string]workflowJob `yaml:"jobs"`
}

// loadWorkflow parses a GitHub Actions workflow with a real YAML parser, so
// reformatting the file can't break tests that only care about its jobs.
func loadWorkflow(t *testing.T, path string) workflow {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var wf workflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return wf
}

// TestCIWorkflowRunsVulnCheck guards the vulnerability scan added for audit
// finding F01: CI runs govulncheck over the whole module in the same job as
// the tests, so a vulnerability this code can actually reach fails the build.
func TestCIWorkflowRunsVulnCheck(t *testing.T) {
	wf := loadWorkflow(t, ".github/workflows/ci.yml")

	job, ok := wf.Jobs["test"]
	if !ok {
		t.Fatalf("workflow has no %q job", "test")
	}

	vulnFound := false
	testFound := false
	for _, step := range job.Steps {
		for _, line := range strings.Split(step.Run, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.Contains(trimmed, "govulncheck") {
				if !strings.Contains(trimmed, "./...") {
					t.Errorf("govulncheck step does not scan the whole module: %q", trimmed)
				}
				vulnFound = true
			}
			if strings.Contains(trimmed, "go test ./...") {
				testFound = true
			}
		}
	}
	if !vulnFound {
		t.Errorf("job %q has no govulncheck step", "test")
	}
	if !testFound {
		t.Errorf("job %q no longer runs go test ./...", "test")
	}
}
