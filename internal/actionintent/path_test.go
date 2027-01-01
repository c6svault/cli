package actionintent

import (
	"bytes"
	"reflect"
	"testing"
)

func TestPortablePathsAndSharedWindowsFixture(t *testing.T) {
	valid := []string{"/usr/bin/true", `C:\Tools\demo.exe`, "d:/Tools/한글.exe"}
	invalid := []string{"demo.exe", "C:demo.exe", `\Tools\demo.exe`,
		`\\server\share\demo.exe`, `\\?\C:\demo.exe`, `\\.\pipe\demo`,
		"C:/demo.exe:stream", "//server/demo", "C:/bad?.exe", "C:/bad\n.exe", "/bad\x00path"}
	for _, p := range valid {
		if !IsAbsolutePath(p) {
			t.Fatalf("rejected portable path %q", p)
		}
	}
	for _, p := range invalid {
		if IsAbsolutePath(p) {
			t.Fatalf("accepted ambiguous path %q", p)
		}
	}
	intent := processIntent(t)
	intent.Process.Executable, intent.Process.WorkingDirectory = `C:\DEMO PREVIEW\synthetic-demo.exe`, `C:\DEMO PREVIEW\작업`
	intent.Process.Arguments = []string{"literal & $ ;", `quoted "argument"`, `trailing\`, "한글"}
	envelope, err := SealForChannel(testChannelKey, testBinding, intent, bytes.NewReader(make([]byte, 12)))
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenForChannel(testChannelKey, testBinding, envelope); err != nil || !reflect.DeepEqual(opened, intent) {
		t.Fatal("Windows intent changed", err)
	}
}
