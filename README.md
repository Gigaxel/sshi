# sshi

`sshi` is a small dependency-free Go TUI for choosing an SSH target.

It discovers hosts from `~/.ssh/config` `Host` entries, follows `Include`
directives, skips wildcard host patterns, and adds host aliases from
`/etc/hosts`. After a host is selected it prompts for a
username and lets you choose key-based or password authentication.

For key authentication, `sshi` lists private key files it can detect in
`~/.ssh`. For password authentication, it starts `ssh` with public key auth
disabled and lets the system `ssh` client prompt for the password.

## Run

```sh
go run .
```

## Build

```sh
go build -o sshi .
```

## Controls

- `j` / `k` or Up / Down: move selection
- Enter: select
- `q`: quit
