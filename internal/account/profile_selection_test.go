package account

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestResolveExactIDTakesPrecedenceOverAnotherProfilesAlias(t *testing.T) {
	store := NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	now := time.Now()
	original, err := store.Upsert("https://c6s.example", "google", "work", "usr_work", "org_work", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	// A generated acc_* ID is also a legal alias and sorts before "work".
	shadow, err := store.Upsert("https://other.example", "apple", original.ID, "usr_other", "org_other", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, selection := range []string{original.ID, "work", "WORK", shadow.ID} {
		want := original
		if selection == shadow.ID {
			want = shadow
		}
		got, err := store.Resolve(selection)
		if err != nil || got != want {
			t.Fatalf("selector %q resolved incorrect profile: %v", selection, err)
		}
	}
	store.Select(original.ID)
	if got, err := store.Resolve(""); err != nil || got != original {
		t.Fatal("process selection was shadowed")
	}
	store.Select("")
	if got, err := store.Resolve(""); err != nil || got != original {
		t.Fatal("persisted default was shadowed")
	}
}

func TestRemovedProfileIDCannotFallBackToAnAlias(t *testing.T) {
	store := NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	now := time.Now()
	original, err := store.Upsert("https://c6s.example", "google", "work", "usr_work", "org_work", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	shadow, err := store.Upsert("https://other.example", "apple", original.ID, "usr_other", "org_other", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Remove(original.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Resolve(original.ID); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("removed ID fell back to an alias: %v", err)
	}
	if got, err := store.Resolve(shadow.ID); err != nil || got != shadow {
		t.Fatal("shadow profile unavailable via own ID")
	}
	ordinary, err := store.Upsert("https://ordinary.example", "google", "acc_short", "usr_ordinary", "org_ordinary", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.Resolve("ACC_SHORT"); err != nil || got != ordinary {
		t.Fatal("ordinary case-insensitive alias changed")
	}
}
