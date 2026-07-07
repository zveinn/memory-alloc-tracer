package main

import (
	"fmt"
	"os"
)

// colorOn enables ANSI colors only for terminal output; NO_COLOR disables,
// CLICOLOR_FORCE enables even when piped.
var colorOn = func() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("CLICOLOR_FORCE") != "" {
		return true
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}()

func paint(code, s string) string {
	if !colorOn {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func red(s string) string    { return paint("31;1", s) }
func yellow(s string) string { return paint("33;1", s) }
func green(s string) string  { return paint("32", s) }
func cyan(s string) string   { return paint("36;1", s) }
func dim(s string) string    { return paint("2", s) }
func bold(s string) string   { return paint("1", s) }

// severity tags
func tCrit() string { return red("[CRIT]") }
func tWarn() string { return yellow("[WARN]") }
func tOK() string   { return green("[ ok ]") }
func tInfo() string { return cyan("[info]") }

// section prints a colored section header padded to a fixed width.
func section(title string) {
	line := "── " + title + " "
	for len([]rune(line)) < 76 {
		line += "─"
	}
	fmt.Println(cyan(line))
}
