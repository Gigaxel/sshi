package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type HostEntry struct {
	Alias    string
	HostName string
	User     string
	Source   string
}

func (h HostEntry) Label() string {
	label := h.Alias
	if h.HostName != "" && h.HostName != h.Alias {
		label += " -> " + h.HostName
	}
	if h.User != "" {
		label += " as " + h.User
	}
	if h.Source != "" {
		label += " [" + filepath.Base(h.Source) + "]"
	}
	return label
}

type SSHKey struct {
	Name string
	Path string
}

type AuthMethod int

const (
	AuthMethodKey AuthMethod = iota
	AuthMethodPassword
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sshi:", err)
		os.Exit(1)
	}
}

func run() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("find home directory: %w", err)
	}

	hosts, err := discoverHosts(home)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return fmt.Errorf("no SSH hosts found in %s or /etc/hosts", filepath.Join(home, ".ssh", "config"))
	}

	hostLabels := make([]string, len(hosts))
	for i, host := range hosts {
		hostLabels[i] = host.Label()
	}

	hostIndex, err := selectMenu("Select SSH host", hostLabels)
	if err != nil {
		return err
	}
	host := hosts[hostIndex]

	username, err := promptLine("Username", defaultUsername(host))
	if err != nil {
		return err
	}

	authIndex, err := selectMenu("Authentication method", []string{"SSH key", "Password"})
	if err != nil {
		return err
	}

	method := AuthMethodPassword
	keyPath := ""
	if authIndex == 0 {
		method = AuthMethodKey
		keys, err := discoverSSHKeys(home)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			return fmt.Errorf("no private SSH keys found in %s", filepath.Join(home, ".ssh"))
		}

		keyLabels := make([]string, len(keys))
		for i, key := range keys {
			keyLabels[i] = key.Name
		}

		keyIndex, err := selectMenu("Select SSH key", keyLabels)
		if err != nil {
			return err
		}
		keyPath = keys[keyIndex].Path
	}

	args := buildSSHArgs(host, username, method, keyPath)
	fmt.Println()
	fmt.Println("Connecting:", displayCommand("ssh", args))

	cmd := exec.Command("ssh", args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func defaultUsername(host HostEntry) string {
	if host.User != "" {
		return host.User
	}
	current, err := user.Current()
	if err == nil && current.Username != "" {
		return current.Username
	}
	return ""
}

func buildSSHArgs(host HostEntry, username string, method AuthMethod, keyPath string) []string {
	args := []string{}
	switch method {
	case AuthMethodKey:
		args = append(args, "-i", keyPath, "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey")
	case AuthMethodPassword:
		args = append(args, "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no")
	}
	args = append(args, destination(host.Alias, username))
	return args
}

func destination(alias, username string) string {
	username = strings.TrimSpace(username)
	if username == "" {
		return alias
	}
	return username + "@" + alias
}

func discoverHosts(home string) ([]HostEntry, error) {
	configHosts, err := parseSSHConfig(filepath.Join(home, ".ssh", "config"), home)
	if err != nil {
		return nil, err
	}

	etcHosts, err := parseEtcHosts("/etc/hosts")
	if err != nil {
		return nil, err
	}

	hosts := append(configHosts, etcHosts...)
	hosts = dedupeHosts(hosts)
	sort.Slice(hosts, func(i, j int) bool {
		return strings.ToLower(hosts[i].Alias) < strings.ToLower(hosts[j].Alias)
	})
	return hosts, nil
}

func parseSSHConfig(path, home string) ([]HostEntry, error) {
	return parseSSHConfigFile(path, home, map[string]bool{})
}

func parseSSHConfigFile(path, home string, visited map[string]bool) ([]HostEntry, error) {
	path = filepath.Clean(path)
	if visited[path] {
		return nil, nil
	}
	visited[path] = true

	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read ssh config %s: %w", path, err)
	}
	defer file.Close()

	var hosts []HostEntry
	var current []int
	globalUser := ""
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := splitSSHConfigLine(scanner.Text())
		if len(fields) == 0 {
			continue
		}

		key := strings.ToLower(fields[0])
		values := fields[1:]
		switch key {
		case "include":
			included, err := expandIncludeFiles(values, filepath.Dir(path), home)
			if err != nil {
				return nil, err
			}
			for _, includePath := range included {
				includeHosts, err := parseSSHConfigFile(includePath, home, visited)
				if err != nil {
					return nil, err
				}
				hosts = append(hosts, includeHosts...)
			}
		case "host":
			current = current[:0]
			for _, pattern := range values {
				if !isConcreteHost(pattern) {
					continue
				}
				hosts = append(hosts, HostEntry{
					Alias:  pattern,
					User:   globalUser,
					Source: path,
				})
				current = append(current, len(hosts)-1)
			}
		case "hostname":
			if len(values) == 0 {
				continue
			}
			for _, index := range current {
				if hosts[index].HostName == "" {
					hosts[index].HostName = values[0]
				}
			}
		case "user":
			if len(values) == 0 {
				continue
			}
			if len(current) == 0 && len(hosts) == 0 {
				globalUser = values[0]
				continue
			}
			for _, index := range current {
				hosts[index].User = values[0]
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan ssh config %s: %w", path, err)
	}

	return hosts, nil
}

func splitConfigLine(line string) []string {
	var fields []string
	var current strings.Builder
	var quote rune
	escaped := false

	flush := func() {
		if current.Len() == 0 {
			return
		}
		fields = append(fields, current.String())
		current.Reset()
	}

	for _, r := range line {
		if escaped {
			current.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
				continue
			}
			current.WriteRune(r)
			continue
		}
		if r == '#' {
			break
		}
		if r == '"' || r == '\'' {
			quote = r
			continue
		}
		if unicode.IsSpace(r) {
			flush()
			continue
		}
		current.WriteRune(r)
	}
	if escaped {
		current.WriteRune('\\')
	}
	flush()

	return fields
}

func splitSSHConfigLine(line string) []string {
	fields := splitConfigLine(line)
	if len(fields) == 0 {
		return fields
	}

	if key, value, ok := strings.Cut(fields[0], "="); ok && key != "" {
		out := []string{key}
		if value != "" {
			out = append(out, value)
		}
		return append(out, fields[1:]...)
	}

	if len(fields) < 2 {
		return fields
	}
	if fields[1] == "=" {
		return append(fields[:1], fields[2:]...)
	}
	if strings.HasPrefix(fields[1], "=") {
		value := strings.TrimPrefix(fields[1], "=")
		out := fields[:1]
		if value != "" {
			out = append(out, value)
		}
		return append(out, fields[2:]...)
	}

	return fields
}

func expandIncludeFiles(patterns []string, baseDir, home string) ([]string, error) {
	var files []string
	for _, pattern := range patterns {
		pattern = expandHome(pattern, home)
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(baseDir, pattern)
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("expand include pattern %s: %w", pattern, err)
		}
		sort.Strings(matches)
		files = append(files, matches...)
	}
	return files, nil
}

func expandHome(path, home string) string {
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(home, strings.TrimPrefix(path, "~/"))
	}
	return path
}

func isConcreteHost(pattern string) bool {
	return pattern != "" && !strings.HasPrefix(pattern, "!") && !strings.ContainsAny(pattern, "*?")
}

func parseEtcHosts(path string) ([]HostEntry, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read hosts file %s: %w", path, err)
	}
	defer file.Close()

	var hosts []HostEntry
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := splitConfigLine(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		address := fields[0]
		for _, alias := range fields[1:] {
			if !isConcreteHost(alias) {
				continue
			}
			hosts = append(hosts, HostEntry{
				Alias:    alias,
				HostName: address,
				Source:   path,
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan hosts file %s: %w", path, err)
	}

	return dedupeHosts(hosts), nil
}

func dedupeHosts(hosts []HostEntry) []HostEntry {
	seen := map[string]bool{}
	out := hosts[:0]
	for _, host := range hosts {
		key := strings.ToLower(host.Alias)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, host)
	}
	return out
}

func discoverSSHKeys(home string) ([]SSHKey, error) {
	sshDir := filepath.Join(home, ".ssh")
	entries, err := os.ReadDir(sshDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read ssh directory %s: %w", sshDir, err)
	}

	var keys []SSHKey
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		path := filepath.Join(sshDir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if isPrivateSSHKey(entry.Name(), data) {
			keys = append(keys, SSHKey{Name: entry.Name(), Path: path})
		}
	}

	sort.Slice(keys, func(i, j int) bool {
		return strings.ToLower(keys[i].Name) < strings.ToLower(keys[j].Name)
	})
	return keys, nil
}

func isPrivateSSHKey(name string, data []byte) bool {
	lowerName := strings.ToLower(name)
	if strings.HasSuffix(lowerName, ".pub") ||
		lowerName == "config" ||
		strings.HasPrefix(lowerName, "known_hosts") ||
		strings.HasSuffix(lowerName, ".old") ||
		strings.HasSuffix(lowerName, ".bak") {
		return false
	}

	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		return true
	}
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		firstLine, _, _ := bytes.Cut(trimmed, []byte("\n"))
		return bytes.Contains(firstLine, []byte("PRIVATE KEY-----"))
	}
	return false
}

func selectMenu(title string, items []string) (int, error) {
	if len(items) == 0 {
		return -1, fmt.Errorf("no items available for %s", title)
	}

	restore, err := enableRawMode()
	if err != nil {
		return promptNumberedMenu(title, items)
	}
	defer restore()

	selected := 0
	for {
		renderMenu(os.Stdout, title, items, selected)
		key, err := readMenuKey(os.Stdin)
		if err != nil {
			return -1, err
		}

		switch key {
		case menuKeyUp:
			selected--
			if selected < 0 {
				selected = len(items) - 1
			}
		case menuKeyDown:
			selected++
			if selected >= len(items) {
				selected = 0
			}
		case menuKeyEnter:
			return selected, nil
		case menuKeyQuit:
			return -1, errors.New("cancelled")
		}
	}
}

type menuKey int

const (
	menuKeyUnknown menuKey = iota
	menuKeyUp
	menuKeyDown
	menuKeyEnter
	menuKeyQuit
)

func enableRawMode() (func(), error) {
	stateCmd := exec.Command("stty", "-g")
	stateCmd.Stdin = os.Stdin
	state, err := stateCmd.Output()
	if err != nil {
		return nil, err
	}

	rawCmd := exec.Command("stty", "-icanon", "-echo", "min", "1", "time", "0")
	rawCmd.Stdin = os.Stdin
	if output, err := rawCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}

	restored := false
	return func() {
		if restored {
			return
		}
		restoreCmd := exec.Command("stty", strings.TrimSpace(string(state)))
		restoreCmd.Stdin = os.Stdin
		_ = restoreCmd.Run()
		fmt.Fprint(os.Stdout, "\x1b[?25h\x1b[0m")
		restored = true
	}, nil
}

func renderMenu(w io.Writer, title string, items []string, selected int) {
	fmt.Fprint(w, "\x1b[?25l\x1b[H\x1b[2J")
	fmt.Fprintln(w, title)
	fmt.Fprintln(w)
	for i, item := range items {
		if i == selected {
			fmt.Fprintf(w, "\x1b[7m> %s\x1b[0m\n", item)
			continue
		}
		fmt.Fprintf(w, "  %s\n", item)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Use Up/Down or j/k, Enter to select, q to quit.")
}

func readMenuKey(r io.Reader) (menuKey, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return menuKeyUnknown, err
	}

	switch first[0] {
	case 3, 'q', 'Q':
		return menuKeyQuit, nil
	case '\r', '\n':
		return menuKeyEnter, nil
	case 'j', 'J', 's', 'S':
		return menuKeyDown, nil
	case 'k', 'K', 'w', 'W':
		return menuKeyUp, nil
	case 27:
		var seq [2]byte
		if _, err := io.ReadFull(r, seq[:]); err != nil {
			return menuKeyUnknown, nil
		}
		if seq[0] == '[' {
			switch seq[1] {
			case 'A':
				return menuKeyUp, nil
			case 'B':
				return menuKeyDown, nil
			}
		}
	}

	return menuKeyUnknown, nil
}

func promptNumberedMenu(title string, items []string) (int, error) {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println(title)
		fmt.Println()
		for i, item := range items {
			fmt.Printf("  %d. %s\n", i+1, item)
		}
		fmt.Print("\nSelect: ")

		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return -1, err
		}
		choice, convErr := strconv.Atoi(strings.TrimSpace(line))
		if convErr == nil && choice >= 1 && choice <= len(items) {
			return choice - 1, nil
		}
		if errors.Is(err, io.EOF) {
			return -1, errors.New("no selection provided")
		}
		fmt.Println("Invalid selection.")
	}
}

func promptLine(prompt, defaultValue string) (string, error) {
	reader := bufio.NewReader(os.Stdin)
	if defaultValue != "" {
		fmt.Printf("%s [%s]: ", prompt, defaultValue)
	} else {
		fmt.Printf("%s: ", prompt)
	}

	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}

	value := strings.TrimSpace(line)
	if value == "" {
		return defaultValue, nil
	}
	return value, nil
}

func displayCommand(name string, args []string) string {
	parts := []string{name}
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}

func shellQuote(arg string) string {
	if arg == "" {
		return "''"
	}
	for _, r := range arg {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("@%_+=:,./-", r) {
			continue
		}
		return "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	return arg
}
