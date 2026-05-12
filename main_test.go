package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseSSHConfig(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	includeDir := filepath.Join(sshDir, "conf.d")
	mustMkdir(t, includeDir)

	mustWrite(t, filepath.Join(sshDir, "config"), `
User default-user
Include conf.d/*.conf

Host prod staging
  HostName prod.example.com
  User deploy

Host equals
  HostName=equals.example.com
  User=equals-user

Host wildcard-*
  HostName ignored.example.com

Host *
  User ignored
`)
	mustWrite(t, filepath.Join(includeDir, "db.conf"), `
Host db
  HostName db.internal
`)

	hosts, err := parseSSHConfig(filepath.Join(sshDir, "config"), home)
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]HostEntry{}
	for _, host := range hosts {
		got[host.Alias] = host
	}

	assertHost(t, got["prod"], "prod", "prod.example.com", "deploy")
	assertHost(t, got["staging"], "staging", "prod.example.com", "deploy")
	assertHost(t, got["equals"], "equals", "equals.example.com", "equals-user")
	assertHost(t, got["db"], "db", "db.internal", "")

	if _, ok := got["wildcard-*"]; ok {
		t.Fatal("wildcard host should not be listed")
	}
	if _, ok := got["*"]; ok {
		t.Fatal("Host * should not be listed")
	}
}

func TestParseEtcHosts(t *testing.T) {
	home := t.TempDir()
	hostsFile := filepath.Join(home, "hosts")
	mustWrite(t, hostsFile, `
127.0.0.1 localhost local.test # loopback names
10.0.0.5 prod prod.internal
::1 ip6-localhost
`)

	hosts, err := parseEtcHosts(hostsFile)
	if err != nil {
		t.Fatal(err)
	}

	got := aliases(hosts)
	want := []string{"localhost", "local.test", "prod", "prod.internal", "ip6-localhost"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("aliases mismatch\n got: %v\nwant: %v", got, want)
	}

	byAlias := map[string]HostEntry{}
	for _, host := range hosts {
		byAlias[host.Alias] = host
	}
	if byAlias["prod"].HostName != "10.0.0.5" {
		t.Fatalf("prod address mismatch: %#v", byAlias["prod"])
	}
}

func TestDiscoverSSHKeys(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	mustMkdir(t, sshDir)

	mustWrite(t, filepath.Join(sshDir, "id_ed25519"), "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n")
	mustWrite(t, filepath.Join(sshDir, "id_rsa"), "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n")
	mustWrite(t, filepath.Join(sshDir, "id_ed25519.pub"), "ssh-ed25519 AAA")
	mustWrite(t, filepath.Join(sshDir, "known_hosts"), "example.com ssh-ed25519 AAA")
	mustWrite(t, filepath.Join(sshDir, "note.txt"), "not a key")

	keys, err := discoverSSHKeys(home)
	if err != nil {
		t.Fatal(err)
	}

	got := make([]string, len(keys))
	for i, key := range keys {
		got[i] = key.Name
	}
	want := []string{"id_ed25519", "id_rsa"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keys mismatch\n got: %v\nwant: %v", got, want)
	}
}

func TestBuildSSHArgs(t *testing.T) {
	host := HostEntry{Alias: "prod"}

	got := buildSSHArgs(host, "alice", AuthMethodKey, "/home/alice/.ssh/id_ed25519")
	want := []string{"-i", "/home/alice/.ssh/id_ed25519", "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey", "alice@prod"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("key args mismatch\n got: %v\nwant: %v", got, want)
	}

	got = buildSSHArgs(host, "alice", AuthMethodPassword, "")
	want = []string{"-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no", "alice@prod"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("password args mismatch\n got: %v\nwant: %v", got, want)
	}
}

func assertHost(t *testing.T, host HostEntry, alias, hostName, user string) {
	t.Helper()
	if host.Alias != alias || host.HostName != hostName || host.User != user {
		t.Fatalf("host mismatch for %s: %#v", alias, host)
	}
}

func aliases(hosts []HostEntry) []string {
	out := make([]string, len(hosts))
	for i, host := range hosts {
		out[i] = host.Alias
	}
	return out
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
