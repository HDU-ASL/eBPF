package identity

import "testing"

func TestPIDReuseAndBoot(t *testing.T) {
	a := Process("host", "boot", 42, 100)
	if a == Process("host", "boot", 42, 101) || a == Process("host", "other", 42, 100) {
		t.Fatal("identity reused")
	}
}
func TestExecHistoryAndGap(t *testing.T) {
	i := NewImages()
	a := i.ObserveExec("p", 10)
	if a != 1 {
		t.Fatal(a)
	}
	b := i.ObserveExec("p", 11)
	if b != 2 {
		t.Fatal(b)
	}
	if i.Resolve("p", 12) != nil || i.Resolve("p", 11) != nil {
		t.Fatal("old image survives gap")
	}
	if i.ObserveExec("p", 12) != 3 {
		t.Fatal("history overwritten")
	}
}
func TestObjectAndSocketGenerations(t *testing.T) {
	if File("h", "b", "a", 1, 8, 1, 123) == File("h", "b", "a", 1, 8, 1, 124) {
		t.Fatal("same path object merged")
	}
	if Connection("h", "b", 1, 2, 3) == Connection("h", "b", 1, 2, 4) {
		t.Fatal("socket reuse merged")
	}
}
