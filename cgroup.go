package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const cgroupRoot = "/sys/fs/cgroup"

// cgSlab holds per-cgroup slab charges from memory.stat. SLAB_ACCOUNT
// caches (inode, dentry, and most other named caches) are charged to the
// allocating process's cgroup at allocation time — the closest thing the
// kernel offers to "which process owns this slab memory".
type cgSlab struct {
	path    string // relative to cgroupRoot
	depth   int
	slab    uint64 // bytes
	reclaim uint64
	unrecl  uint64
	pids    []int
}

func readCgroupSlab() []*cgSlab {
	// cgroup v2 only: unified hierarchy with memory controller.
	if _, err := os.Stat(cgroupRoot + "/cgroup.controllers"); err != nil {
		return nil
	}
	var out []*cgSlab
	const maxDepth = 4
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxDepth {
			return
		}
		if cg := readOneCgroup(dir, depth); cg != nil {
			out = append(out, cg)
		}
		ents, err := os.ReadDir(filepath.Join(cgroupRoot, dir))
		if err != nil {
			return
		}
		for _, e := range ents {
			if e.IsDir() {
				walk(filepath.Join(dir, e.Name()), depth+1)
			}
		}
	}
	walk("", 0)
	sort.Slice(out, func(i, j int) bool { return out[i].slab > out[j].slab })
	return out
}

func readOneCgroup(dir string, depth int) *cgSlab {
	b, err := os.ReadFile(filepath.Join(cgroupRoot, dir, "memory.stat"))
	if err != nil {
		return nil
	}
	cg := &cgSlab{path: dir, depth: depth}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "slab":
			cg.slab = v
		case "slab_reclaimable":
			cg.reclaim = v
		case "slab_unreclaimable":
			cg.unrecl = v
		}
	}
	if cg.slab == 0 {
		cg.slab = cg.reclaim + cg.unrecl
	}
	if cg.slab == 0 {
		return nil
	}
	if p, err := os.ReadFile(filepath.Join(cgroupRoot, dir, "cgroup.procs")); err == nil {
		for _, s := range strings.Fields(string(p)) {
			if pid, err := strconv.Atoi(s); err == nil {
				cg.pids = append(cg.pids, pid)
				if len(cg.pids) >= 3 {
					break
				}
			}
		}
	}
	return cg
}

func procComm(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return "?"
	}
	return strings.TrimSpace(string(b))
}

// printCgroupSlab ties slab memory to processes via memcg charging: the
// cgroup that allocated (accounted) slab is charged for it, and its member
// PIDs are listed. Values are hierarchical — children are included in
// parents — so read it as a tree, not a sum.
func printCgroupSlab(n int, totalSlabKB uint64) {
	cgs := readCgroupSlab()
	if len(cgs) == 0 {
		return
	}
	section("SLAB BY CGROUP (who got charged)")
	fmt.Printf("  %-52s %12s %12s  %s\n", "CGROUP", "SLAB", "UNRECL", "PIDS")
	var accounted uint64
	shown := 0
	for _, cg := range cgs {
		if cg.depth == 1 {
			accounted += cg.slab
		}
		if shown >= n || cg.slab < 16<<20 { // hide <16MB entries
			continue
		}
		shown++
		name := cg.path
		if name == "" {
			name = "/"
		}
		if len(name) > 50 {
			name = "..." + name[len(name)-47:]
		}
		var pids []string
		for _, pid := range cg.pids {
			pids = append(pids, fmt.Sprintf("%s(%d)", procComm(pid), pid))
		}
		fmt.Printf("  %-52s %12s %12s  %s\n",
			strings.Repeat("  ", max(cg.depth-1, 0))+name,
			human(float64(cg.slab)), human(float64(cg.unrecl)), strings.Join(pids, " "))
	}
	if totalSlabKB > 0 {
		un := int64(totalSlabKB)*1024 - int64(accounted)
		if un > 0 {
			fmt.Printf("  %s\n", dim(fmt.Sprintf(
				"charged to cgroups: %s of %s total slab · %s unaccounted (kernel-internal, IRQ, !SLAB_ACCOUNT caches)",
				human(float64(accounted)), humanKB(totalSlabKB), human(float64(un)))))
		}
	}
	fmt.Println(dim("  values are hierarchical (children included in parents); charge goes to the"))
	fmt.Println(dim("  allocating cgroup — objects can outlive it (offline memcgs stay charged)"))
	fmt.Println()
}
