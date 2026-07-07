package main

import (
	"bufio"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// live mode: a 2x2 full-screen grid, refreshed per interval.
//   top-left:     slab cache growth over time (per allocated object type)
//   top-right:    memory & reclaim activity (meminfo deltas, vmstat counters)
//   bottom-left:  hottest allocation call sites (kmem tracepoints)
//   bottom-right: physical fragmentation of zone Normal, per order

type attrAgg struct {
	count uint64
	bytes uint64
	comms map[string]uint64
}

type liveState struct {
	mu     sync.Mutex
	window map[string]*attrAgg
	events uint64
	lost   uint64
}

func (ls *liveState) swap() (map[string]*attrAgg, uint64, uint64) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	w, ev, lost := ls.window, ls.events, ls.lost
	ls.window = map[string]*attrAgg{}
	ls.events, ls.lost = 0, 0
	return w, ev, lost
}

// liveSnap is one point-in-time reading of every data source the grid shows.
type liveSnap struct {
	slabs []*slabCache
	mi    meminfo
	vm    map[string]uint64
	frag  []*zoneFrag
}

var vmKeys = []string{
	"pgscan_kswapd", "pgscan_direct", "pgsteal_kswapd", "pgsteal_direct",
	"compact_stall", "compact_success", "compact_fail", "oom_kill", "pgmajfault",
}

func takeSnap() (*liveSnap, error) {
	slabs, err := readSlabinfo()
	if err != nil {
		return nil, err
	}
	mi, _ := readMeminfo()
	return &liveSnap{
		slabs: slabs,
		mi:    mi,
		vm:    readVMStat(vmKeys...),
		frag:  readFragmentation(),
	}, nil
}

func runLive(interval time.Duration) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "live mode needs root (/proc/slabinfo + tracing)")
		return 1
	}
	base, err := takeSnap()
	if err != nil {
		fmt.Fprintf(os.Stderr, "initial snapshot: %v\n", err)
		return 1
	}
	tr := tracefsDir()
	if tr == "" {
		fmt.Fprintln(os.Stderr, "tracefs not accessible")
		return 1
	}

	rev := newReverter()
	defer rev.restoreAll()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

	// Enable the kmem allocation tracepoints unfiltered (clearing any
	// pre-existing filter); originals are saved first and restored on any
	// exit path, including panic and signal.
	events := []string{"kmem/kmalloc", "kmem/kmalloc_node", "kmem/kmem_cache_alloc", "kmem/kmem_cache_alloc_node"}
	enabled := 0
	for _, ev := range events {
		basePath := tr + "/events/" + ev
		if _, err := os.Stat(basePath); err != nil {
			continue
		}
		if rev.saveFile(basePath+"/filter") != nil || rev.saveFile(basePath+"/enable") != nil {
			continue
		}
		_ = os.WriteFile(basePath+"/filter", []byte("0"), 0o600)
		if os.WriteFile(basePath+"/enable", []byte("1"), 0o600) != nil {
			continue
		}
		enabled++
	}
	if enabled == 0 {
		fmt.Fprintln(os.Stderr, "could not enable kmem tracepoints")
		return 1
	}

	pipe, err := os.Open(tr + "/trace_pipe")
	if err != nil {
		fmt.Fprintf(os.Stderr, "open trace_pipe: %v\n", err)
		return 1
	}
	defer pipe.Close()

	ls := &liveState{window: map[string]*attrAgg{}}
	go liveReader(pipe, ls, loadKallsyms())

	// Alternate screen + hidden cursor; restored on every exit path.
	fmt.Print("\033[?1049h\033[?25l")
	defer fmt.Print("\033[?25h\033[?1049l")

	start := time.Now()
	prev := base
	renderGrid(start, interval, base, prev, prev, map[string]*attrAgg{}, 0, 0)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-sig:
			return 0 // defers restore tracefs and the terminal
		case <-tick.C:
			cur, err := takeSnap()
			if err != nil {
				continue
			}
			w, ev, lost := ls.swap()
			renderGrid(start, interval, base, prev, cur, w, ev, lost)
			prev = cur
		}
	}
}

func liveReader(f *os.File, ls *liveState, st *symtab) {
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "LOST") && strings.Contains(line, "EVENTS") {
			ls.mu.Lock()
			ls.lost += parseLost(line)
			ls.mu.Unlock()
			continue
		}
		m := reBytes.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		b, _ := strconv.ParseUint(m[1], 10, 64)
		site := "?"
		if sm := reSite.FindStringSubmatch(line); sm != nil {
			site = sm[1]
			if reHex.MatchString(site) {
				if st != nil {
					if a, err := strconv.ParseUint(site, 16, 64); err == nil {
						if s := st.resolve(a); s != "" {
							site = s
						}
					}
				}
			} else if i := strings.IndexByte(site, '+'); i > 0 {
				site = site[:i]
			}
		}
		comm := "?"
		if cm := reComm.FindStringSubmatch(line); cm != nil {
			comm = resolveTask(strings.TrimSpace(cm[1]), cm[2])
		}
		ls.mu.Lock()
		a := ls.window[site]
		if a == nil {
			a = &attrAgg{comms: map[string]uint64{}}
			ls.window[site] = a
		}
		a.count++
		a.bytes += b
		a.comms[comm]++
		ls.events++
		ls.mu.Unlock()
	}
}

// parseLost extracts N from "CPU:2 [LOST 12345 EVENTS]".
func parseLost(line string) uint64 {
	fields := strings.Fields(line)
	for i, f := range fields {
		if strings.Contains(f, "LOST") && i+1 < len(fields) {
			if n, err := strconv.ParseUint(fields[i+1], 10, 64); err == nil {
				return n
			}
		}
	}
	return 0
}

// ---- grid rendering ----

func renderGrid(start time.Time, interval time.Duration,
	base, prev, cur *liveSnap, w map[string]*attrAgg, ev, lost uint64,
) {
	rows, cols := termSize()
	halfW := (cols - 3) / 2
	body := rows - 2 // header line + spare
	topH := body / 2
	botH := body - topH

	var b strings.Builder
	b.WriteString("\033[H\033[2J")
	rate := uint64(float64(ev) / interval.Seconds())
	b.WriteString(bold(fmt.Sprintf(" memory-analysis live · %s · up %s · %d ev/s",
		time.Now().Format("15:04:05"), time.Since(start).Round(time.Second), rate)))
	if lost > 0 {
		b.WriteString(yellow(fmt.Sprintf(" · LOST %d", lost)))
	}
	b.WriteString(dim("   Ctrl-C quits, settings auto-restore\n"))

	tl := paneSlab(halfW, topH, base, prev, cur)
	tr := paneVM(halfW, topH, prev, cur)
	bl := paneSites(halfW, botH, w, interval)
	br := paneFrag(halfW, botH, prev, cur)

	sep := dim("│")
	for i := 0; i < topH; i++ {
		b.WriteString(padTo(lineAt(tl, i), halfW) + " " + sep + " " + lineAt(tr, i) + "\n")
	}
	for i := 0; i < botH; i++ {
		b.WriteString(padTo(lineAt(bl, i), halfW) + " " + sep + " " + lineAt(br, i) + "\n")
	}
	os.Stdout.WriteString(b.String())
}

func lineAt(lines []string, i int) string {
	if i < len(lines) {
		return lines[i]
	}
	return ""
}

// paneSlab: cache growth, current window and cumulative since start.
func paneSlab(w, h int, base, prev, cur *liveSnap) []string {
	out := []string{cyan(rule("SLAB GROWTH (Δwin / Δtot)", w))}
	out = append(out, dim(fmt.Sprintf(" %-20s %11s %9s %9s", "CACHE", "OBJECTS", "Δwin", "Δtot")))
	type growRow struct {
		c        *slabCache
		dwB, dtB int64
	}
	prevBy := map[string]*slabCache{}
	for _, c := range prev.slabs {
		prevBy[c.name] = c
	}
	baseBy := map[string]*slabCache{}
	for _, c := range base.slabs {
		baseBy[c.name] = c
	}
	var grows []growRow
	for _, c := range cur.slabs {
		g := growRow{c: c}
		if p := prevBy[c.name]; p != nil {
			g.dwB = int64(c.totalBytes) - int64(p.totalBytes)
		}
		if p := baseBy[c.name]; p != nil {
			g.dtB = int64(c.totalBytes) - int64(p.totalBytes)
		}
		grows = append(grows, g)
	}
	sort.Slice(grows, func(i, j int) bool {
		a, z := grows[i], grows[j]
		if a.dtB != z.dtB {
			return a.dtB > z.dtB
		}
		if a.dwB != z.dwB {
			return a.dwB > z.dwB
		}
		return a.c.totalBytes > z.c.totalBytes
	})
	for _, g := range grows {
		if len(out) >= h {
			break
		}
		trend := dim("·")
		switch {
		case g.dwB > 0:
			trend = yellow("↑")
		case g.dwB < 0:
			trend = green("↓")
		}
		out = append(out, fmt.Sprintf(" %-20s %11d %9s %9s %s",
			clip(g.c.name, 20), g.c.numObjs, human(float64(g.dwB)), human(float64(g.dtB)), trend))
	}
	return out
}

// paneVM: memory headroom and the kernel's struggle indicators — direct
// reclaim, compaction stalls, and OOM kills are the leading signals that a
// machine is heading toward allocation failure.
func paneVM(w, h int, prev, cur *liveSnap) []string {
	out := []string{cyan(rule("MEMORY / RECLAIM ACTIVITY", w))}
	dKB := func(k string) string {
		d := int64(cur.mi[k]) - int64(prev.mi[k])
		s := "Δ" + human(float64(d)*1024)
		if d > 0 {
			s = "Δ+" + human(float64(d)*1024)
		}
		return s
	}
	mem := func(label, key string, badGrow bool) string {
		d := int64(cur.mi[key]) - int64(prev.mi[key])
		line := fmt.Sprintf(" %-11s %10s  %s", label, humanKB(cur.mi[key]), dKB(key))
		if badGrow && d > 0 || !badGrow && d < 0 {
			return yellow(line)
		}
		return line
	}
	out = append(out,
		mem("MemFree", "MemFree", false),
		mem("MemAvail", "MemAvailable", false),
		mem("SReclaim", "SReclaimable", true),
		mem("SUnreclaim", "SUnreclaim", true),
		fmt.Sprintf(" %-11s %10s  Writeback %s", "Dirty", humanKB(cur.mi["Dirty"]), humanKB(cur.mi["Writeback"])),
	)
	dv := func(k string) uint64 { return cur.vm[k] - prev.vm[k] }
	scan := fmt.Sprintf(" pgscan      kswapd +%d · direct +%d", dv("pgscan_kswapd"), dv("pgscan_direct"))
	if dv("pgscan_direct") > 0 {
		scan = yellow(scan) // direct reclaim = allocations are stalling
	}
	out = append(out, scan,
		fmt.Sprintf(" pgsteal     kswapd +%d · direct +%d", dv("pgsteal_kswapd"), dv("pgsteal_direct")),
	)
	comp := fmt.Sprintf(" compaction  stall +%d · ok +%d · fail +%d",
		dv("compact_stall"), dv("compact_success"), dv("compact_fail"))
	if dv("compact_fail") > 0 {
		comp = yellow(comp)
	}
	out = append(out, comp)
	oom := fmt.Sprintf(" oom_kill    +%d (total %d)", dv("oom_kill"), cur.vm["oom_kill"])
	if dv("oom_kill") > 0 {
		oom = red(oom)
	}
	out = append(out, oom,
		fmt.Sprintf(" majfault    +%d", dv("pgmajfault")))
	if len(out) > h {
		out = out[:h]
	}
	return out
}

// paneSites: hottest allocation call sites in the last window.
func paneSites(w, h int, win map[string]*attrAgg, interval time.Duration) []string {
	out := []string{cyan(rule(fmt.Sprintf("TOP ALLOCATION SITES (last %s)", interval), w))}
	out = append(out, dim(fmt.Sprintf(" %8s %8s  %-30s %s", "RATE/s", "BYTES", "CALL SITE", "BY")))
	type siteRow struct {
		site string
		a    *attrAgg
	}
	var sites []siteRow
	for s, a := range win {
		sites = append(sites, siteRow{s, a})
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i].a.count > sites[j].a.count })
	if len(sites) == 0 {
		out = append(out, dim(" collecting..."))
	}
	for _, s := range sites {
		if len(out) >= h {
			break
		}
		out = append(out, fmt.Sprintf(" %8.0f %8s  %-30s %s",
			float64(s.a.count)/interval.Seconds(), human(float64(s.a.bytes)),
			clip(s.site, 30), clip(topComms(s.a.comms, 1), max(w-52, 8))))
	}
	return out
}

// paneFrag: per-order free-block availability for zone Normal — the exact
// signal that precedes "OOM with free memory" (order-N allocation failure).
func paneFrag(w, h int, prev, cur *liveSnap) []string {
	out := []string{cyan(rule("FRAGMENTATION zone Normal (usable blocks/order)", w))}
	zc := findZone(cur.frag, "Normal")
	zp := findZone(prev.frag, "Normal")
	if zc == nil {
		return append(out, dim(" zone Normal not found"))
	}
	pageKB := uint64(os.Getpagesize()) / 1024
	order, exact := zc.maxUsableOrder()
	status := fmt.Sprintf(" max usable order: %d (%s)", order, humanKB(pageKB<<max(order, 0)))
	switch {
	case order < 3:
		status = red(status + "  ← 32KB allocs failing")
	case order < 5:
		status = yellow(status)
	default:
		status = green(status)
	}
	if !exact {
		status += dim(" approx")
	}
	out = append(out, status)
	if zc.highAtomicKB > 0 {
		out = append(out, yellow(fmt.Sprintf(" highatomic reserve: %s (off-limits)", humanKB(zc.highAtomicKB))))
	}
	// Zone-level accounting: allocated pages are not "blocks" anywhere —
	// this is where the free blocks went (usually page cache under IO).
	if zc.haveZoneinfo && zc.managed > 0 {
		pageB := float64(os.Getpagesize())
		used := zc.managed - zc.freePages
		var dFree int64
		if zp != nil && zp.haveZoneinfo {
			dFree = int64(zc.freePages) - int64(zp.freePages)
		}
		out = append(out, fmt.Sprintf(" managed %s · free %s (%.1f%%) Δ%s",
			human(float64(zc.managed)*pageB), human(float64(zc.freePages)*pageB),
			float64(zc.freePages)/float64(zc.managed)*100, human(float64(dFree)*pageB)))
		var kern uint64
		if used > zc.zFile+zc.zAnon {
			kern = used - zc.zFile - zc.zAnon
		}
		fileLine := fmt.Sprintf(" used %s = file %s + anon %s + kernel/slab %s",
			human(float64(used)*pageB), human(float64(zc.zFile)*pageB),
			human(float64(zc.zAnon)*pageB), human(float64(kern)*pageB))
		var dFile int64
		if zp != nil && zp.haveZoneinfo {
			dFile = int64(zc.zFile) - int64(zp.zFile)
		}
		if dFile != 0 {
			fileLine += fmt.Sprintf("  (file Δ%s)", human(float64(dFile)*pageB))
		}
		out = append(out, fileLine)
		wm := fmt.Sprintf(" watermarks min %s · low %s · high %s",
			human(float64(zc.wmin)*pageB), human(float64(zc.wlow)*pageB), human(float64(zc.whigh)*pageB))
		switch {
		case zc.freePages <= zc.wmin:
			wm = red(wm + "  ← below min: allocations stalling")
		case zc.freePages <= zc.wlow:
			wm = yellow(wm + "  ← below low: kswapd reclaiming")
		}
		out = append(out, wm)
	}
	// usable = allocatable by normal requests (excludes HighAtomic/CMA);
	// total = every free block in the zone (raw buddyinfo). A large gap
	// means free memory is locked away in reserves.
	counts := zc.usable
	var prevCounts []uint64
	if zp != nil {
		prevCounts = zp.usable
	}
	if !zc.havePagetype {
		counts = zc.buddy
		if zp != nil {
			prevCounts = zp.buddy
		}
	}
	out = append(out, dim(fmt.Sprintf(" %-5s %9s %11s %11s %8s", "ORDER", "SIZE", "USABLE", "TOTAL", "Δusable")))
	for o, n := range counts {
		if len(out) >= h {
			break
		}
		var total uint64
		if o < len(zc.buddy) {
			total = zc.buddy[o]
		}
		usable := fmt.Sprintf("%11d", n)
		if !zc.havePagetype {
			usable = fmt.Sprintf("%11s", "?") // pagetypeinfo unreadable
		}
		var d int64
		if o < len(prevCounts) {
			d = int64(n) - int64(prevCounts[o])
		}
		trend := dim("·")
		switch {
		case d > 0:
			trend = green("↑")
		case d < 0:
			trend = yellow("↓")
		}
		line := fmt.Sprintf(" %5d %9s %s %11d %+8d %s", o, humanKB(pageKB<<o), usable, total, d, trend)
		if zc.havePagetype && n == 0 && o >= 3 {
			mark := "✗"
			if total > 0 {
				mark = "✗ reserve-only" // free blocks exist but are fenced off
			}
			line = red(fmt.Sprintf(" %5d %9s %s %11d %+8d %s", o, humanKB(pageKB<<o), usable, total, d, mark))
		}
		out = append(out, line)
	}
	return out
}

func findZone(zones []*zoneFrag, name string) *zoneFrag {
	for _, z := range zones {
		if z.zone == name && z.node == "0" {
			return z
		}
	}
	for _, z := range zones {
		if z.zone == name {
			return z
		}
	}
	return nil
}

// ---- terminal helpers ----

var ansiRe = regexp.MustCompile("\x1b\\[[0-9;]*m")

func visLen(s string) int { return len([]rune(ansiRe.ReplaceAllString(s, ""))) }

// padTo pads (or plain-text clips) s to exactly w visible columns.
func padTo(s string, w int) string {
	v := visLen(s)
	switch {
	case v < w:
		return s + strings.Repeat(" ", w-v)
	case v > w:
		r := []rune(ansiRe.ReplaceAllString(s, ""))
		return string(r[:w])
	}
	return s
}

func rule(title string, width int) string {
	line := "── " + title + " "
	for len([]rune(line)) < width {
		line += "─"
	}
	return string([]rune(line)[:width])
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// termSize returns the terminal dimensions, defaulting to 40x120.
func termSize() (rows, cols int) {
	var ws struct{ rows, cols, x, y uint16 }
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL,
		uintptr(syscall.Stdout), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 || ws.rows == 0 || ws.cols == 0 {
		return 40, 120
	}
	return int(ws.rows), int(ws.cols)
}
