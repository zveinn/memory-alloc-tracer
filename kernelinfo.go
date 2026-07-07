package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// meminfo holds /proc/meminfo values in KiB.
type meminfo map[string]uint64

func readMeminfo() (meminfo, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	mi := meminfo{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err == nil {
			mi[strings.TrimSuffix(fields[0], ":")] = v
		}
	}
	return mi, sc.Err()
}

// human renders a byte count as a short human-readable string.
func human(b float64) string {
	if b < 0 {
		return "-" + human(-b)
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for b >= 1024 && i < len(units)-1 {
		b /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", b, units[i])
}

func humanKB(kb uint64) string { return human(float64(kb) * 1024) }

func printOverview(mi meminfo) {
	section("SYSTEM MEMORY OVERVIEW")
	total := mi["MemTotal"]
	rows := []struct{ label, key string }{
		{"Total RAM", "MemTotal"},
		{"Free", "MemFree"},
		{"Available", "MemAvailable"},
		{"Page cache", "Cached"},
		{"Buffers", "Buffers"},
		{"Anonymous", "AnonPages"},
		{"Shmem", "Shmem"},
		{"Slab total", "Slab"},
		{"  reclaimable", "SReclaimable"},
		{"  unreclaimable", "SUnreclaim"},
		{"Page tables", "PageTables"},
		{"Kernel stacks", "KernelStack"},
		{"Vmalloc used", "VmallocUsed"},
		{"Percpu", "Percpu"},
		{"Swap total", "SwapTotal"},
		{"Swap free", "SwapFree"},
	}
	for _, r := range rows {
		v, ok := mi[r.key]
		if !ok {
			continue
		}
		pct := ""
		if total > 0 && r.key != "MemTotal" && !strings.HasPrefix(r.key, "Swap") {
			pct = fmt.Sprintf("  (%.1f%% of RAM)", float64(v)/float64(total)*100)
		}
		fmt.Printf("  %-16s %12s%s\n", r.label, humanKB(v), pct)
	}
	accounted := mi["MemFree"] + mi["Cached"] + mi["Buffers"] + mi["AnonPages"] +
		mi["Slab"] + mi["PageTables"] + mi["KernelStack"] + mi["VmallocUsed"] + mi["Percpu"]
	if total > accounted {
		fmt.Printf("  %-16s %12s  (drivers, hugepages, untracked)\n", "Other", humanKB(total-accounted))
	}
	fmt.Println()
}

// zoneFrag describes free-memory fragmentation for one memory zone.
type zoneFrag struct {
	node string
	zone string
	// buddy holds free block counts per order across all migrate types
	// (from /proc/buddyinfo, world-readable).
	buddy []uint64
	// usable holds free block counts per order excluding the
	// HighAtomic/CMA/Isolate reserves that normal GFP_KERNEL allocations
	// cannot use (from /proc/pagetypeinfo, root only).
	usable         []uint64
	highAtomicKB   uint64
	blocksByType   map[string]uint64
	totalBlocks    uint64
	havePagetype   bool
	pageBlockOrder int
	// zone accounting from /proc/zoneinfo, in pages. Free blocks are only
	// the buddy allocator's organization of FREE memory — allocated pages
	// are not blocks, so "used" is only meaningful at the zone level.
	managed      uint64
	freePages    uint64
	wmin         uint64
	wlow         uint64
	whigh        uint64
	zFile        uint64 // page cache pages in this zone
	zAnon        uint64 // anonymous pages in this zone
	haveZoneinfo bool
}

func readFragmentation() []*zoneFrag {
	var zones []*zoneFrag
	byKey := map[string]*zoneFrag{}

	if f, err := os.Open("/proc/buddyinfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			// Node 0, zone   Normal   203161 863902 ...
			if len(fields) < 5 || fields[0] != "Node" {
				continue
			}
			z := &zoneFrag{
				node:         strings.TrimSuffix(fields[1], ","),
				zone:         fields[3],
				blocksByType: map[string]uint64{},
			}
			for _, s := range fields[4:] {
				n, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					break
				}
				z.buddy = append(z.buddy, n)
			}
			zones = append(zones, z)
			byKey[z.node+"/"+z.zone] = z
		}
		f.Close()
	}

	parsePagetypeinfo(byKey)
	parseZoneinfo(byKey)
	return zones
}

// parseZoneinfo fills zone-level page accounting (world-readable).
func parseZoneinfo(byKey map[string]*zoneFrag) {
	f, err := os.Open("/proc/zoneinfo")
	if err != nil {
		return
	}
	defer f.Close()
	var z *zoneFrag
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "Node" && len(fields) >= 4 {
			z = byKey[strings.TrimSuffix(fields[1], ",")+"/"+fields[3]]
			continue
		}
		if z == nil || len(fields) < 2 {
			continue
		}
		u := func(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }
		// per-cpu pageset lines use "high:"/"count:" (with colon) and do
		// not collide with the watermark keys below.
		switch fields[0] {
		case "pages":
			if len(fields) >= 3 && fields[1] == "free" {
				z.freePages = u(fields[2])
				z.haveZoneinfo = true
			}
		case "min":
			z.wmin = u(fields[1])
		case "low":
			z.wlow = u(fields[1])
		case "high":
			z.whigh = u(fields[1])
		case "managed":
			z.managed = u(fields[1])
		case "nr_zone_active_file", "nr_zone_inactive_file":
			z.zFile += u(fields[1])
		case "nr_zone_active_anon", "nr_zone_inactive_anon":
			z.zAnon += u(fields[1])
		}
	}
}

func parsePagetypeinfo(byKey map[string]*zoneFrag) {
	f, err := os.Open("/proc/pagetypeinfo")
	if err != nil {
		return
	}
	defer f.Close()

	const (
		modeNone = iota
		modeFree
		modeBlocks
	)
	mode := modeNone
	var blockTypes []string
	pageBlockOrder := 0
	pageSize := uint64(os.Getpagesize())

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "Page block order:"):
			fields := strings.Fields(line)
			pageBlockOrder, _ = strconv.Atoi(fields[len(fields)-1])
			continue
		case strings.Contains(line, "Free pages count per migrate type at order"):
			mode = modeFree
			continue
		case strings.Contains(line, "Number of blocks type"):
			fields := strings.Fields(line)
			// "Number of blocks type <T1> <T2> ..."
			if len(fields) > 4 {
				blockTypes = fields[4:]
			}
			mode = modeBlocks
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "Node" {
			continue
		}
		node := strings.TrimSuffix(fields[1], ",")
		zone := strings.TrimSuffix(fields[3], ",")
		z := byKey[node+"/"+zone]
		if z == nil {
			continue
		}
		z.havePagetype = true
		z.pageBlockOrder = pageBlockOrder
		switch mode {
		case modeFree:
			// Node 0, zone Normal, type Unmovable <counts per order>
			if len(fields) < 7 || fields[4] != "type" {
				continue
			}
			typ := fields[5]
			for order, s := range fields[6:] {
				n, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					break
				}
				for len(z.usable) <= order {
					z.usable = append(z.usable, 0)
				}
				switch typ {
				case "HighAtomic":
					z.highAtomicKB += (n << order) * pageSize / 1024
				case "CMA", "Isolate":
					// unusable for normal allocations
				default:
					z.usable[order] += n
				}
			}
		case modeBlocks:
			// Node 0, zone Normal <counts per block type>
			for i, s := range fields[4:] {
				if i >= len(blockTypes) {
					break
				}
				n, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					break
				}
				z.blocksByType[blockTypes[i]] += n
				z.totalBlocks += n
			}
		}
	}
}

// maxUsableOrder returns the highest order with free blocks available to
// normal allocations, or -1. Falls back to raw buddyinfo (which cannot
// exclude the HighAtomic reserve) when pagetypeinfo was unreadable.
func (z *zoneFrag) maxUsableOrder() (order int, exact bool) {
	order = -1
	if z.havePagetype {
		for o, n := range z.usable {
			if n > 0 {
				order = o
			}
		}
		return order, true
	}
	for o, n := range z.buddy {
		if n > 0 {
			order = o
		}
	}
	return order, false
}

func printFrag(zones []*zoneFrag) {
	section("PHYSICAL FRAGMENTATION (buddy allocator)")
	pageKB := uint64(os.Getpagesize()) / 1024
	for _, z := range zones {
		fmt.Printf("  Node %s zone %-8s free blocks per order:", z.node, z.zone)
		for _, n := range z.buddy {
			fmt.Printf(" %d", n)
		}
		fmt.Println()
		order, exact := z.maxUsableOrder()
		if order >= 0 {
			qual := "largest block usable by normal allocations"
			if !exact {
				qual = "largest free block (incl. reserves; run as root for exact view)"
			}
			fmt.Printf("    %s: order %d (%s contiguous)\n", qual, order, humanKB(pageKB<<order))
		}
		if z.highAtomicKB > 0 {
			fmt.Printf("    HighAtomic reserve (off-limits to normal allocations): %s\n", humanKB(z.highAtomicKB))
		}
		if z.totalBlocks > 0 {
			un := z.blocksByType["Unmovable"]
			fmt.Printf("    pageblocks: %d total, %.1f%% Unmovable (slab/kernel — compaction cannot move these)\n",
				z.totalBlocks, float64(un)/float64(z.totalBlocks)*100)
		}
	}
	if vs := readVMStat("compact_stall", "compact_fail", "compact_success"); len(vs) > 0 {
		fmt.Printf("  compaction since boot: stalls=%d success=%d fail=%d\n",
			vs["compact_stall"], vs["compact_success"], vs["compact_fail"])
	}
	fmt.Println()
}

func readVMStat(keys ...string) map[string]uint64 {
	f, err := os.Open("/proc/vmstat")
	if err != nil {
		return nil
	}
	defer f.Close()
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	out := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && want[fields[0]] {
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				out[fields[0]] = v
			}
		}
	}
	return out
}
