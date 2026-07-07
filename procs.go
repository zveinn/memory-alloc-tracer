package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// procInfo summarizes one process's memory footprint the way the kernel's
// oom_badness() sees it: RSS + swap entries + page tables, in pages.
type procInfo struct {
	pid     int
	name    string
	rssKB   uint64
	swapKB  uint64
	pteKB   uint64
	vszKB   uint64
	oomAdj  int
	badness uint64 // pages, before oom_score_adj scaling
	bpfFDs  int    // BPF/perf-event fds held; -1 = unreadable
}

func (p *procInfo) immune() bool { return p.oomAdj <= -1000 }

func readProcs() []*procInfo {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []*procInfo
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		p := readOneProc(pid)
		if p != nil {
			out = append(out, p)
		}
	}
	// Kill-order sort: immune processes last, others by badness descending.
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.immune() != b.immune() {
			return !a.immune()
		}
		return a.badness > b.badness
	})
	return out
}

func readOneProc(pid int) *procInfo {
	dir := "/proc/" + strconv.Itoa(pid)
	st, err := os.ReadFile(dir + "/status")
	if err != nil {
		return nil
	}
	p := &procInfo{pid: pid}
	haveRSS := false
	for _, line := range strings.Split(string(st), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v := func() uint64 { n, _ := strconv.ParseUint(fields[1], 10, 64); return n }
		switch fields[0] {
		case "Name:":
			p.name = fields[1]
		case "VmRSS:":
			p.rssKB = v()
			haveRSS = true
		case "VmSwap:":
			p.swapKB = v()
		case "VmPTE:":
			p.pteKB = v()
		case "VmSize:":
			p.vszKB = v()
		}
	}
	if !haveRSS {
		return nil // kernel thread
	}
	if b, err := os.ReadFile(dir + "/oom_score_adj"); err == nil {
		p.oomAdj, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	p.badness = (p.rssKB + p.swapKB + p.pteKB) / 4 // KB -> 4K pages
	p.bpfFDs = countSpecialFDs(dir + "/fd")
	return p
}

// countSpecialFDs counts open BPF program/map/link and perf-event fds —
// the userspace handles behind kprobes, tracepoints, and BPF trampolines.
func countSpecialFDs(fdDir string) int {
	ents, err := os.ReadDir(fdDir)
	if err != nil {
		return -1
	}
	n := 0
	for i, e := range ents {
		if i >= 50000 {
			break
		}
		l, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(l, "anon_inode:") &&
			(strings.Contains(l, "bpf") || strings.Contains(l, "perf_event")) {
			n++
		}
	}
	return n
}

func printProcs(procs []*procInfo, n int) {
	section(fmt.Sprintf("PROCESS ALLOCATIONS (oom_badness kill order, top %d)", n))
	fmt.Printf("  %3s %-22s %8s %10s %9s %8s %10s %6s %10s %8s\n",
		"#", "NAME", "PID", "RSS", "SWAP", "PGTBL", "VSZ", "ADJ", "BADNESS", "BPF/PERF")
	var totalRSS, totalSwap uint64
	shown := 0
	for i, p := range procs {
		totalRSS += p.rssKB
		totalSwap += p.swapKB
		if shown >= n {
			continue
		}
		shown++
		badness := strconv.FormatUint(p.badness, 10)
		if p.immune() {
			badness = "immune"
		}
		bpf := ""
		switch {
		case p.bpfFDs > 0:
			bpf = strconv.Itoa(p.bpfFDs)
		case p.bpfFDs < 0:
			bpf = "?"
		}
		fmt.Printf("  %3d %-22s %8d %10s %9s %8s %10s %6d %10s %8s\n",
			i+1, p.name, p.pid, humanKB(p.rssKB), humanKB(p.swapKB),
			humanKB(p.pteKB), humanKB(p.vszKB), p.oomAdj, badness, bpf)
	}
	fmt.Printf("  TOTAL userspace across %d processes: RSS %s, swap %s\n",
		len(procs), humanKB(totalRSS), humanKB(totalSwap))
	fmt.Println(dim("  kernel slab is charged to no process — if slab dominates, rank #1 is not the real consumer"))
	fmt.Println()
}
