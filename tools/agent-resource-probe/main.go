// Command agent-resource-probe reads the actual agent's native cgroup after the
// maximum publication/renewal/retry/cancellation workload. Its own small observer cost is included.
package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func main() {
	if err := measure(); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL agent native resource:", err)
		os.Exit(1)
	}
}
func measure() error {
	read := func(name string) (string, error) {
		raw, e := os.ReadFile("/sys/fs/cgroup/" + name) // #nosec G304 -- names are compiled cgroup files, never input.
		return strings.TrimSpace(string(raw)), e
	}
	for name, want := range map[string]string{"memory.max": "100663296", "pids.max": "64", "cpu.max": "100000 100000"} {
		got, e := read(name)
		if e != nil || got != want {
			return fmt.Errorf("wrong %s limit", name)
		}
	}
	peak, e := read("memory.peak")
	if e != nil {
		return e
	}
	n, e := strconv.ParseUint(peak, 10, 64)
	if e != nil || n == 0 || n >= 96<<20 {
		return fmt.Errorf("peak outside96MiB: %s", peak)
	}
	events, e := read("memory.events")
	if e != nil {
		return e
	}
	for _, line := range strings.Split(events, "\n") {
		v := strings.Fields(line)
		if len(v) == 2 && (v[0] == "oom" || v[0] == "oom_kill") && v[1] != "0" {
			return fmt.Errorf("OOM event")
		}
	}
	cpu, e := read("cpu.stat")
	if e != nil {
		return e
	}
	for _, line := range strings.Split(cpu, "\n") {
		v := strings.Fields(line)
		if len(v) == 2 && v[0] == "usage_usec" {
			fmt.Printf("agent native: peak_bytes=%d cpu_usec=%s memory_limit=100663296 pids=64 cpu=1 oom=0\n", n, v[1])
			return nil
		}
	}
	return fmt.Errorf("missing CPU observation")
}
