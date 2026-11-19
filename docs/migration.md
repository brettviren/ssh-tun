# Moving the vcsh ssh configs to ssh-tun

This replaces the forwards in `~/.ssh/config` and `~/.ssh/config.<host>`
(the vcsh `dots` repo) with `examples/config.toml`.

## `~/.ssh/config`

```diff
 # This should be a symlink not in vcsh control to a config.<host>.
 Include config.local
+# Host aliases for tunnels landing on this host, written by `ssh-tun sync`
+# (per host, not in vcsh; a missing file is ignored).
+Include config.ssh-tun
 ...
-# See also config.local
-Host hierocles
-     LocalForward 1993 localhost:993
-     LocalForward 1143 localhost:143
-     LocalForward 2525 localhost:25
-     LocalForward 3128 localhost:3128
-
-Host haiku
-     # agentsview pg.
-     # this is PG's default port which will mess up if you have PG running locally.
-     LocalForward 5432 localhost:5432
```

- **mail** and **http-proxy:** these become the `mail` and `http-proxy`
  tunnels, from every seat to hierocles.
- **haiku's PostgreSQL:** this becomes `pg-haiku`, which is commented out
  in the example. Uncomment it if you still want it, and use
  `ssh-tun up pg-haiku` when you need it.

## `~/.ssh/config.<host>`

Delete each file's `Host hierocles` block (or the whole file, if that block
is all it holds):

- **Syncthing protocol ports 2200N:** the `syncthing` tunnel replaces these.
  It keeps 22001 for haiku and 22003 for hokum, so the syncthing device
  addresses already pointing at hierocles stay valid.
- **Syncthing web UI ports 839N:** web-ui serves these now, at
  `http://syncthing.HOST.localhost:8484/`.

In `config.haiku`, the commented `RemoteForward 2222` and `RemoteForward 5432`
lines under `Host wcgpu0` can go too. `gitea-home` replaces the first one.

## Syncthing device addresses

```
ssh-tun ls -a      # every pair's port
```

| pair | address, set on both sides for the other |
|------|-------------------------------------------|
| haiku ⇄ hierocles | `tcp://127.0.0.1:22001` (unchanged) |
| hokum ⇄ hierocles | `tcp://127.0.0.1:22003` (unchanged) |
| haiku ⇄ wcgpu0 | `tcp://127.0.0.1:22011` |
| hokum ⇄ wcgpu0 | `tcp://127.0.0.1:22013` |

heather (22002) and helios (22004) are dropped. helios isn't in the host
list. heather is a work laptop, not a home seat. To keep heather's tunnel,
give heather `id = 2` and set `from = "home+seat, heather"` on `syncthing`.
That keeps port 22002 for hierocles and gives it 22012 for wcgpu0.

## Order on each host

1. `uv tool install --editable ~/dev/ssh-tun`, and put the config in
   `~/.config/ssh-tun/config.toml` (and in vcsh).
2. Remove the old forwards above. Close long-running interactive ssh
   sessions that still hold them, or `ssh-tun check` will flag them and the
   new tunnels will back off until they're gone.
3. Run `ssh-tun check`, then `ssh-tun install`.

A host that only receives tunnels (wcgpu0, hierocles) runs no links. To get
the `gitea-home` alias there, run `ssh-tun sync` once on it, or
`ssh-tun install` so the alias stays current.
