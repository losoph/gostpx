package state

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLockIsExclusiveAndBlocks(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	unlock1, err := Lock(statePath)
	if err != nil {
		t.Fatalf("first Lock error: %v", err)
	}

	acquired := make(chan func(), 1)
	go func() {
		unlock2, err := Lock(statePath)
		if err == nil {
			acquired <- unlock2
		}
	}()

	select {
	case unlock2 := <-acquired:
		unlock2()
		unlock1()
		t.Fatal("second Lock acquired while first was held")
	case <-time.After(150 * time.Millisecond):
	}

	unlock1()
	unlock1() // double release must be safe

	select {
	case unlock2 := <-acquired:
		unlock2()
	case <-time.After(3 * time.Second):
		t.Fatal("second Lock was not acquired after release")
	}
}

func TestUpdateCreatesStateWhenMissing(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	if err := Update(statePath, func(st *State) { st.Mode = "off" }); err != nil {
		t.Fatalf("Update on missing state error: %v", err)
	}
	st, err := Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode != "off" {
		t.Fatalf("mode = %q, want off", st.Mode)
	}
}
