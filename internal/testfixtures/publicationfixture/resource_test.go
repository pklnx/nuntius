package publicationfixture

import (
	"fmt"
	"os"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestComposeControlMemoryReserve(t *testing.T) {
	raw, err := os.ReadFile("../../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Services map[string]struct {
			Memory      string            `yaml:"mem_limit"`
			PIDs        int               `yaml:"pids_limit"`
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	control, ok := config.Services["nuntius"]
	if !ok || control.Memory != "256m" || control.PIDs != 128 {
		t.Fatal("production control hard memory/PID limits changed")
	}
	want := fmt.Sprintf("%dMiB", ControlGoMemoryLimit>>20)
	if got := control.Environment["GOMEMLIMIT"]; got != want {
		t.Fatalf("production control Go budget=%q, native probes require %q to reserve separate CLI memory", got, want)
	}
}
