package command

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/c6svault/cli/internal/actionintent"
)

// RFC 0040: the owner approves the contents of the program and its scripts, so a request
// carries their hashes and nothing runs after one of them changed.

var (
	errProgramUnavailable = errors.New("the program of this request doesn't exist or isn't a file")
	errTooManyFiles       = errors.New("this request names too many scripts")

	interpreterName = regexp.MustCompile(`^(sh|bash|zsh|dash|ksh|fish|python|node|nodejs|deno|bun|ruby|perl|php|lua|osascript|Rscript|pwsh|powershell|java)[0-9.]*(\.exe)?$`)
	shellName       = regexp.MustCompile(`^(sh|bash|zsh|dash|ksh|fish|pwsh|powershell)(\.exe)?$`)
	scriptName      = regexp.MustCompile(`(?i)\.(sh|bash|zsh|fish|command|py|js|mjs|cjs|ts|mts|cts|rb|pl|php|lua|ps1|bat|cmd|exe|jar|scpt|applescript)$`)
	assignment      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

// changedFileError names the first file that isn't what the owner approved.
type changedFileError struct{ path string }

func (e *changedFileError) Error() string {
	if e.path == "" {
		return "this request was made by an older c6s, which didn't record its files"
	}
	return fmt.Sprintf("%q isn't the file that was approved", e.path)
}

// confirmCheckedFiles finds and reads the files again. Comparing the whole list also catches
// another program under the same name in PATH and another working directory.
func confirmCheckedFiles(process actionintent.Process) error {
	if process.Files == nil {
		return &changedFileError{}
	}
	current, err := checkedFiles(process)
	if errors.Is(err, errProgramUnavailable) {
		return &changedFileError{process.Executable}
	}
	if err != nil {
		return err
	}
	for index, file := range process.Files {
		if index >= len(current) || current[index] != file {
			return &changedFileError{file.Path}
		}
	}
	if len(current) > len(process.Files) {
		return &changedFileError{current[len(process.Files)].Path}
	}
	return nil
}

// checkedFiles returns the program, its interpreter and every script that the arguments name.
// A file that can't be read is an error, because nobody could tell whether it changed.
func checkedFiles(process actionintent.Process) ([]actionintent.CheckedFile, error) {
	directory := process.WorkingDirectory
	if directory == "" {
		current, err := os.Getwd()
		if err == nil {
			// The shell may have reached the same directory through a link.
			current, err = filepath.EvalSymlinks(current)
		}
		if err != nil {
			return nil, err
		}
		directory = current
	}
	found := fileFinder{directory: directory}
	if info, err := os.Stat(process.Executable); err != nil || !info.Mode().IsRegular() {
		return nil, errProgramUnavailable
	}
	found.program(process.Executable, process.Arguments, 0)
	if found.err == nil && len(found.files) > actionintent.MaximumCheckedFiles {
		return nil, errTooManyFiles
	}
	return found.files, found.err
}

type fileFinder struct {
	directory string
	files     []actionintent.CheckedFile
	err       error
}

// program adds a file that will be started with these arguments.
func (f *fileFinder) program(path string, arguments []string, depth int) {
	head := f.add(path)
	if line, ok := bytes.CutPrefix(head, []byte("#!")); ok && depth < 4 {
		line, _, _ = bytes.Cut(line, []byte("\n"))
		if fields := strings.Fields(string(line)); len(fields) > 0 && filepath.IsAbs(fields[0]) {
			f.program(fields[0], fields[1:], depth+1)
		}
	}
	name := filepath.Base(path)
	if name == "env" && depth < 4 {
		search := os.Getenv("PATH")
		for index, argument := range arguments {
			if value, ok := strings.CutPrefix(argument, "PATH="); ok {
				search = value
			}
			if strings.HasPrefix(argument, "-") || assignment.MatchString(argument) {
				continue
			}
			if started, ok := f.lookUp(argument, search); ok {
				f.program(started, arguments[index+1:], depth+1)
				return
			}
		}
	}
	interprets := interpreterName.MatchString(name)
	for _, argument := range arguments {
		if f.isScript(argument, interprets) {
			f.add(f.resolve(f.directory, argument))
		} else if _, value, ok := strings.Cut(argument, "="); ok && f.isScript(value, false) {
			f.add(f.resolve(f.directory, value))
		} else if shellName.MatchString(name) && strings.ContainsAny(argument, " \t\n;&|()") {
			f.shellText(argument, 0)
		}
		if !strings.HasPrefix(argument, "-") {
			interprets = false
		}
	}
}

// shellText finds scripts named in a command line for a shell. It follows quotes and `cd`, and
// doesn't expand anything else.
func (f *fileFinder) shellText(text string, depth int) {
	words := shellWords(text)
	directory := f.directory
	for index, word := range words {
		previous := ""
		if index > 0 {
			previous = words[index-1]
		}
		if previous == "cd" {
			directory = f.resolve(directory, word)
			continue
		}
		reads := previous == "." || previous == "source" || interpreterName.MatchString(filepath.Base(previous))
		if path := f.resolve(directory, word); isScriptFile(path, reads) {
			f.add(path)
		} else if depth < 4 && strings.ContainsAny(word, " \t\n;&|()") {
			// A command line inside this one, such as bash -c "...".
			inner := fileFinder{directory: directory, files: f.files, err: f.err}
			inner.shellText(word, depth+1)
			f.files, f.err = inner.files, inner.err
		}
	}
}

// shellWords splits like a shell, as far as finding file names needs it.
func shellWords(text string) []string {
	var words []string
	var word strings.Builder
	var quote rune
	escaped, started := false, false
	for _, r := range text {
		switch {
		case escaped:
			escaped = false
			word.WriteRune(r)
		case r == '\\' && quote != '\'':
			escaped, started = true, true
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '"' || r == '\''):
			quote, started = r, true
		case quote == 0 && strings.ContainsRune(" \t\r\n;&|()<>`", r):
			if started {
				words = append(words, word.String())
				word.Reset()
				started = false
			}
		default:
			started = true
			word.WriteRune(r)
		}
	}
	if started {
		words = append(words, word.String())
	}
	return words
}

// lookUp resolves a name as env does: through PATH, or from the working directory if it has a slash.
func (f *fileFinder) lookUp(name, search string) (string, bool) {
	if strings.ContainsRune(name, '/') {
		path := f.resolve(f.directory, name)
		info, err := os.Stat(path)
		return path, err == nil && info.Mode().IsRegular()
	}
	for _, directory := range filepath.SplitList(search) {
		path := filepath.Join(f.resolve(f.directory, directory), name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return path, true
		}
	}
	return "", false
}

func (f *fileFinder) resolve(directory, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(directory, path)
}

func (f *fileFinder) isScript(argument string, interpreted bool) bool {
	return argument != "" && isScriptFile(f.resolve(f.directory, argument), interpreted && !strings.HasPrefix(argument, "-"))
}

// isScriptFile keeps data files out, because a run may change those on purpose.
func isScriptFile(path string, interpreted bool) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if interpreted || info.Mode().Perm()&0o111 != 0 || scriptName.MatchString(path) {
		return true
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	start := make([]byte, 2)
	_, err = io.ReadFull(file, start)
	return err == nil && string(start) == "#!"
}

// add hashes a file once and returns how it begins.
func (f *fileFinder) add(path string) []byte {
	if f.err != nil || slices.ContainsFunc(f.files, func(file actionintent.CheckedFile) bool { return file.Path == path }) {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		f.err = err
		return nil
	}
	defer file.Close()
	hash := sha256.New()
	head, err := io.ReadAll(io.TeeReader(io.LimitReader(file, 512), hash))
	if err == nil {
		_, err = io.Copy(hash, file)
	}
	if err != nil {
		f.err = err
		return nil
	}
	f.files = append(f.files, actionintent.CheckedFile{Path: path, SHA256: hex.EncodeToString(hash.Sum(nil))})
	return head
}

// writeCheckedFilesError is for failures before the grant is used.
func writeCheckedFilesError(stderr io.Writer, err error, operation string, machine bool) int {
	code := "request_files_unreadable"
	var changed *changedFileError
	if errors.As(err, &changed) {
		code = "request_file_changed"
	} else if errors.Is(err, errProgramUnavailable) {
		code = "request_program_unavailable"
	}
	if !machine {
		fmt.Fprintf(stderr, "%s\n", err)
	}
	return writeRequestInputError(stderr, actionintent.NewInputError(code, actionintent.SecretReference{}), operation, machine)
}
